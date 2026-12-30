package uk.devops.opsdesk

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import java.io.File
import java.io.IOException
import java.net.URL
import java.io.OutputStream
import java.security.DigestOutputStream
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONException

data class Release(val version: String, val apk: String) {
    val tag get() = Updater.TAG + version
}

data class UpdateState(
    val release: Release? = null,
    val busy: Boolean = false,
    val error: String? = null,
    val checking: Boolean = false,
    val checkedAt: Long = 0L,
    val said: String? = null,
)

/**
 * Updates from the repository's release page. The file must match the release's checksum, be this app and
 * be newer; and Android itself only installs it over this app when it is signed with the same key.
 */
class Updater(private val context: Context, private val store: SessionStore) {
    private val state = MutableStateFlow(UpdateState(known(store.updateFound)))
    val ui = state.asStateFlow()
    private val one = Mutex()

    /** Android asks the user once whether this app may install apps, itself included. */
    fun allowed() = context.packageManager.canRequestPackageInstalls()

    /** Looks for a newer version, at most every few hours unless [now]. Says nothing when it can't be reached. */
    suspend fun check(now: Boolean = false): Release? = withContext(Dispatchers.IO) {
        one.withLock {
            val age = System.currentTimeMillis() - store.updateChecked
            if (!now && age in 0 until CHECK_MS) return@withLock state.value.release
            if (now) state.update { it.copy(checking = true, error = null) }
            try {
                val found = newest(String(get(LIST, FEED_MAX)), BuildConfig.VERSION_NAME)
                val checked = System.currentTimeMillis()
                store.updateChecked = checked
                if (found != null && found.version != store.updateFound) context.app.log.info("update", "Version ${found.version} is available")
                store.updateSeen = seen(store.updateFound, store.updateSeen, found?.version, checked)
                store.updateFound = found?.version
                state.update {
                    it.copy(
                        release = found,
                        checking = false,
                        checkedAt = checked,
                        said = if (found != null) "Version ${found.version} is available." else if (now) "You have the newest version." else it.said,
                    )
                }
                found
            } catch (_: IOException) {
                if (now) {
                    state.update { it.copy(checking = false, said = "Could not reach the release page.") }
                }
                null
            } catch (_: JSONException) {
                if (now) {
                    state.update { it.copy(checking = false, said = "Could not read the release page.") }
                }
                null
            }
        }
    }

    /**
     * Downloads, checks and hands [release] to Android. What follows arrives at [UpdateReceiver]. [still] is asked
     * after the download, which can take minutes: false leaves the update for later.
     */
    suspend fun install(release: Release, still: () -> Boolean = { true }) = withContext(Dispatchers.IO) {
        one.withLock {
            if (state.value.busy) return@withLock // Android already has it
            state.update { it.copy(busy = true, error = null) }
            val file = File(context.cacheDir, "update.apk")
            try {
                val from = "$SERVER/$REPO/releases/download/${release.tag}"
                // Straight to the file: the whole app in memory can be more than an older phone allows.
                val job = currentCoroutineContext()
                val digest = MessageDigest.getInstance("SHA-256")
                DigestOutputStream(file.outputStream(), digest).use {
                    fetch("$from/${release.apk}", APK_MAX, it) { job.ensureActive() }
                }
                val sums = String(get("$from/SHA256SUMS", FEED_MAX))
                if (!matches(digest.digest(), sums, release.apk)) throw IOException("The download is damaged. Try again later.")
                requireNewer(file)
                job.ensureActive() // Android stopped the job meanwhile: not now
                if (still()) commit(file) else idle()
            } catch (e: CancellationException) {
                idle()
                throw e
            } catch (e: IOException) {
                context.app.log.error("update", "Version ${release.version} was not installed: ${e.message}")
                failed(e.message)
            } catch (_: SecurityException) {
                context.app.log.error("update", "Version ${release.version} was not installed: Android did not allow it")
                failed("Android did not allow the update.")
            } finally {
                file.delete()
            }
        }
    }

    /** Whether this phone knew of [release] for long enough to install it by itself. */
    fun ripe(release: Release) = store.updateFound == release.version && ripe(store.updateSeen, System.currentTimeMillis())

    fun idle() = state.update { it.copy(busy = false, error = null) }

    fun failed(why: String?) = state.update { it.copy(busy = false, error = why ?: "The update did not work. Try again later.") }

    private fun requireNewer(file: File) {
        val pm = context.packageManager
        val new = pm.getPackageArchiveInfo(file.path, 0)
        val own = pm.getPackageInfo(context.packageName, 0)
        if (new == null || new.packageName != context.packageName || code(new) <= code(own)) {
            throw IOException("The release page does not have a newer version of this app.")
        }
    }

    private fun commit(file: File) {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(context.packageName)
        params.setSize(file.length())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                session.openWrite("app", 0, file.length()).use { out ->
                    file.inputStream().use { it.copyTo(out) }
                    session.fsync(out)
                }
                val answer = Intent(context, UpdateReceiver::class.java).setAction(UpdateReceiver.RESULT)
                // Mutable: Android adds the result to it.
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
                session.commit(PendingIntent.getBroadcast(context, id, answer, flags).intentSender)
            }
        } catch (e: Exception) {
            // Not left behind: Android allows only so many, and each keeps its copy of the app.
            runCatching { installer.abandonSession(id) }
            throw e
        }
    }

    private fun get(url: String, max: Int): ByteArray =
        java.io.ByteArrayOutputStream().also { fetch(url, max, it) }.toByteArray()

    /** [going] is asked between the pieces, and throws to stop the download. */
    private fun fetch(url: String, max: Int, out: OutputStream, going: () -> Unit = {}) {
        val conn = URL(url).openConnection() as HttpsURLConnection
        try {
            conn.connectTimeout = Api.TIMEOUT_MS
            conn.readTimeout = Api.TIMEOUT_MS
            conn.setRequestProperty("User-Agent", "OpsDesk VPN for Android")
            if (conn.responseCode != 200) throw IOException("The release page answered with an error (${conn.responseCode}).")
            conn.inputStream.use { input ->
                val buffer = ByteArray(64 * 1024)
                var size = 0L
                while (true) {
                    going()
                    val n = input.read(buffer)
                    if (n < 0) break
                    size += n
                    if (size > max) throw IOException("The download is too large.")
                    out.write(buffer, 0, n)
                }
            }
        } finally {
            conn.disconnect()
        }
    }

    companion object {
        const val TAG = "android-v"
        private const val SERVER = BuildConfig.RELEASE_SERVER
        private const val REPO = BuildConfig.RELEASE_REPO
        private val LIST = // GitHub and Gitea answer with the same fields
            if (SERVER == "https://github.com") {
                "https://api.github.com/repos/$REPO/releases?per_page=50"
            } else {
                "$SERVER/api/v1/repos/$REPO/releases?limit=50"
            }
        private const val CHECK_MS = 6 * 3600_000L

        /**
         * How long this phone knows a version before it installs by itself. Should somebody ever publish one in the owner's name, that is the
         * time in which it can be taken back. Who presses the button does not wait.
         */
        private const val WAIT_MS = 24 * 3600_000L
        private const val FEED_MAX = 4 * 1024 * 1024
        private const val APK_MAX = 100 * 1024 * 1024
        private val VERSION = Regex("""(\d{1,3})\.(\d{1,3})\.(\d{1,3})""")

        private fun code(info: android.content.pm.PackageInfo): Long =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                info.versionCode.toLong()
            }

        private fun number(version: String): Int? =
            VERSION.matchEntire(version)?.destructured?.let { (a, b, c) -> a.toInt() * 1_000_000 + b.toInt() * 1_000 + c.toInt() }

        /** The newest finished release of this app that is newer than [current], or null. */
        fun newest(feed: String, current: String): Release? {
            val list = JSONArray(feed)
            return (0 until list.length()).map(list::getJSONObject).mapNotNull { r ->
                val version = r.optString("tag_name").takeIf { it.startsWith(TAG) }?.removePrefix(TAG)
                val assets = r.optJSONArray("assets")
                if (version == null || number(version) == null || assets == null) return@mapNotNull null
                if (r.optBoolean("draft") || r.optBoolean("prerelease")) return@mapNotNull null
                val names = (0 until assets.length()).map { assets.getJSONObject(it).optString("name") }
                Release(version, file(version)).takeIf { it.apk in names && "SHA256SUMS" in names }
            }.maxByOrNull { number(it.version)!! }?.takeIf { newer(it.version, current) }
        }

        /** Since when the version [now] is known. Another one than [before] starts from the beginning, and so does a clock that was set back. */
        fun seen(before: String?, since: Long, now: String?, at: Long): Long = when {
            now == null -> 0L
            now == before && since in 1..at -> since
            else -> at
        }

        fun ripe(since: Long, at: Long): Boolean = since > 0 && at - since >= WAIT_MS

        private fun file(version: String) = "OpsDesk-VPN-$version.apk"

        private fun newer(version: String, current: String) = (number(version) ?: 0) > (number(current) ?: 0)

        /** What an earlier look found, unless it has been installed since. */
        private fun known(version: String?): Release? =
            version?.takeIf { newer(it, BuildConfig.VERSION_NAME) }?.let { Release(it, file(it)) }

        /** Whether [sha256] is what the checksums say about [name]. */
        fun matches(sha256: ByteArray, sums: String, name: String): Boolean {
            val want = sums.lines().map { it.trim().split(Regex("\\s+\\*?"), 2) }.firstOrNull { it.size == 2 && it[1] == name }
            val got = sha256.joinToString("") { "%02x".format(it) }
            return want != null && want[0].equals(got, ignoreCase = true)
        }
    }
}
