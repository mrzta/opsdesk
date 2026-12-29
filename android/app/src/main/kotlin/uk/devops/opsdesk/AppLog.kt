package uk.devops.opsdesk

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.core.content.edit
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * What the app did. It stays on this phone: "Copy diagnostics" has it. Never in it: passwords, codes, cookies, keys,
 * VPN settings, visited addresses, names of Wi-Fi networks and files.
 */
class AppLog(private val app: OpsDeskApp, private val scope: CoroutineScope) {
    private val dir = File(app.noBackupFilesDir, "log")
    private val prefs = app.getSharedPreferences("log", Context.MODE_PRIVATE)
    private val file = LogFile(dir)
    private val disk = Dispatchers.IO.limitedParallelism(1) // the lines stay in order

    fun info(part: String, text: String) = add("info", part, text)
    fun warn(part: String, text: String) = add("warn", part, text)
    fun error(part: String, text: String) = add("error", part, text)

    private fun add(level: String, part: String, text: String, at: Long = System.currentTimeMillis()) {
        val line = LogRules.line(at, level, part, text)
        scope.launch(disk) { quietly { file.add(line) } }
    }

    /** First thing when the app starts: from here on a crash is written down before the app ends. */
    fun start() {
        val before = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, e ->
            try {
                file.add(LogRules.line(System.currentTimeMillis(), "error", "crash", LogRules.crash(e)))
            } catch (_: Throwable) {
                // The app ends anyway; Android must still get to know why.
            }
            before?.uncaughtException(thread, e)
        }
        scope.launch(disk) { for (old in listOf("lines", "lines.new", "crash")) File(dir, old).delete() } // until 4.3 for the server
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) scope.launch(disk) { endings() }
        val old = prefs.getString("version", null)
        if (old != BuildConfig.VERSION_NAME) {
            prefs.edit { putString("version", BuildConfig.VERSION_NAME) }
            if (old != null) info("update", "Updated from $old to ${BuildConfig.VERSION_NAME}")
        }
        info("app", "Version ${BuildConfig.VERSION_NAME} started on Android ${Build.VERSION.RELEASE}")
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

    fun last(): String = try {
        file.last()
    } catch (_: IOException) {
        ""
    }

    /** The server is forgotten, or another one takes its place. */
    suspend fun clear() = withContext(disk) { quietly { file.clear() } }

    /** A full or broken disk must not end the app because of its log. */
    private inline fun quietly(block: () -> Unit) {
        try {
            block()
        } catch (_: IOException) {
            // Without this line, then.
        }
    }
}
