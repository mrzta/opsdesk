package uk.devops.opsdesk

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import android.os.SystemClock
import androidx.annotation.RequiresApi
import androidx.core.content.edit
import java.io.File
import java.io.IOException
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject

/**
 * What the app did, kept on this phone until the app's own server has it (Activity, Logs). Never in it: passwords,
 * codes, cookies, keys, VPN settings, visited addresses, names of Wi-Fi networks and files.
 *
 * It wakes nothing up: it sends while the app runs anyway.
 */
class AppLog(private val app: OpsDeskApp, private val scope: CoroutineScope) {
    private val dir = File(app.noBackupFilesDir, "log")
    private val prefs = app.getSharedPreferences("log", Context.MODE_PRIVATE)
    private val file by lazy { LogFile(File(dir, "lines")) }
    private val disk = Dispatchers.IO.limitedParallelism(1) // the lines stay in order

    /** Another one each time the app starts, so that no line has the name of an earlier one. */
    private val run = UUID.randomUUID().toString().replace("-", "").take(12)
    private val count = AtomicInteger()

    private val bell = Channel<Unit>(Channel.CONFLATED)
    private val sending = Mutex()

    @Volatile private var error = false
    @Volatile private var last = 0L
    @Volatile private var lastEarly = 0L
    @Volatile private var fails = 0

    /** The server no longer takes this session: nothing goes out until there is another. */
    @Volatile private var ended: String? = null

    fun info(part: String, text: String) = add("info", part, text)
    fun warn(part: String, text: String) = add("warn", part, text)
    fun error(part: String, text: String) = add("error", part, text)

    private fun ref() = "$run:${count.incrementAndGet()}"

    private fun add(level: String, part: String, text: String, at: Long = System.currentTimeMillis()) {
        val line = LogRules.line(ref(), at, level, part, text)
        scope.launch(disk) {
            quietly { file.add(line) }
            if (level == "error") error = true
            bell.trySend(Unit)
        }
    }

    /** First thing when the app starts: from here on a crash is written down before the app ends. */
    fun start() {
        val before = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, e ->
            try {
                // A file of its own: the other one may be in use by the thread that just failed.
                dir.mkdirs()
                File(dir, CRASH).appendText(LogRules.line(ref(), System.currentTimeMillis(), "error", "crash", LogRules.crash(e)) + "\n")
            } catch (_: Throwable) {
                // The app ends anyway; Android must still get to know why.
            }
            before?.uncaughtException(thread, e)
        }
        scope.launch(disk) { quietly { crashes() } }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) scope.launch(disk) { quietly { endings() } }
        val old = prefs.getString("version", null)
        if (old != BuildConfig.VERSION_NAME) {
            prefs.edit { putString("version", BuildConfig.VERSION_NAME) }
            if (old != null) info("update", "Updated from $old to ${BuildConfig.VERSION_NAME}")
        }
        info("app", "Version ${BuildConfig.VERSION_NAME} started on Android ${Build.VERSION.RELEASE}")
        scope.launch(Dispatchers.IO) { keepSending() }
    }

    private fun crashes() {
        val crash = File(dir, CRASH)
        if (!crash.exists()) return
        crash.readLines().forEach(file::add)
        crash.delete()
        error = true
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun endings() {
        val seen = prefs.getLong("ended", 0L)
        val new = app.getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(null, 0, 0)
            // The list also has the helpers of the WebView, which come and go.
            .filter { it.processName == app.packageName && it.timestamp > seen }.sortedBy { it.timestamp }.takeLast(5)
        new.forEach {
            val (level, part, text) = LogRules.ended(it.reason, it.status)
            add(level, part, text, it.timestamp)
        }
        if (new.isNotEmpty()) prefs.edit { putLong("ended", new.last().timestamp) }
    }

    /** The server is forgotten, or another one takes its place. */
    suspend fun clear() {
        prefs.edit { remove("no_log") }
        fails = 0
        ended = null
        withContext(disk) { quietly { file.clear() } }
    }

    /** The way to the server is back, or someone signed in: no need to wait out the pause after a failed call. */
    fun again() {
        fails = 0
        bell.trySend(Unit)
    }

    /** From a job that runs anyway: Android can end the app as soon as that is over. */
    suspend fun sendNow() {
        withTimeoutOrNull(NOW_MS) {
            withContext(disk) { } // the lines of just now are in the file
            withContext(Dispatchers.IO) { if ((due() ?: return@withContext) <= SystemClock.elapsedRealtime()) send() }
        }
    }

    private suspend fun keepSending() {
        val started = SystemClock.elapsedRealtime()
        for (ring in bell) {
            while (true) {
                val due = due() ?: break
                val now = SystemClock.elapsedRealtime()
                // What belongs together goes in one call.
                val pause = if (error) LogRules.ERROR_MS else if (last == 0L) started + LogRules.FIRST_MS - now else 0L
                if (due > now) {
                    withTimeoutOrNull(due - now) { bell.receive() }
                    continue
                }
                if (pause > 0) delay(pause)
                send()
            }
        }
    }

    private class Way(val address: String, val cookie: String)

    /** Only to the app's own server, and only while someone is signed in. */
    private fun way(): Way? {
        val address = app.store.address ?: return null
        val kept = app.store.cookie ?: return null
        val cookie = (if (app.onScreen) DeskCookies.get(address) else null) ?: kept
        return Way(address, cookie).takeIf { cookie != ended }
    }

    /** Null when there is nothing to send, or nowhere to send it. */
    private fun due(): Long? {
        val empty = try {
            file.empty()
        } catch (_: IOException) {
            true
        }
        if (empty || prefs.getLong("no_log", 0L) - System.currentTimeMillis() in 1..LogRules.NO_LOG_MS) return null
        if (way() == null) return null
        return LogRules.due(SystemClock.elapsedRealtime(), last, lastEarly, fails, error)
    }

    private suspend fun send() = sending.withLock {
        val way = way() ?: return@withLock
        val now = SystemClock.elapsedRealtime()
        if (error) lastEarly = now
        error = false
        last = now
        // A failed call is not written down: that would be the next thing to send.
        try {
            val lines = file.first()
            if (lines.isEmpty()) return@withLock
            val list = JSONArray()
            lines.forEach { list.put(JSONObject(it)) }
            val input = JSONObject().put("app", "android").put("version", BuildConfig.VERSION_NAME)
                .put("device", Build.MODEL).put("lines", list)
            Api(way.address, app.store.pin, way.cookie).change("logs.send", input)
            file.remove(lines)
            fails = 0
        } catch (_: SignedOut) {
            ended = way.cookie
        } catch (e: ApiError) {
            if (e.code == "not_found") {
                prefs.edit { putLong("no_log", System.currentTimeMillis() + LogRules.NO_LOG_MS) }
            } else {
                fails++
            }
        } catch (_: IOException) {
            fails++
        }
    }

    /** A full or broken disk must not end the app because of its log. */
    private inline fun quietly(block: () -> Unit) {
        try {
            block()
        } catch (_: IOException) {
            // Without this line, then.
        }
    }

    private companion object {
        const val CRASH = "crash"
        const val NOW_MS = 20_000L
    }
}
