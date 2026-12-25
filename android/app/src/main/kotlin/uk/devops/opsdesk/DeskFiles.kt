package uk.devops.opsdesk

import android.Manifest
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.media.MediaScannerConnection
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.util.Base64
import android.webkit.MimeTypeMap
import android.widget.Toast
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import java.io.File
import java.io.IOException
import java.io.OutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject

/** Saves what the screens download to the phone's Downloads. */
class DeskFiles(
    private val context: Context,
    private val origin: String,
    private val api: () -> Api,
    private val askStorage: () -> Unit,
    /** A file is in Downloads: its address, its type and its name. */
    private val kept: (Uri, String, String) -> Unit,
) {
    /** A file being written: [done] keeps it, [drop] leaves nothing behind. */
    private class Target(val out: OutputStream, val uri: () -> Uri?, val done: () -> Unit, val drop: () -> Unit)

    /** A file the page made itself; it arrives in pieces. */
    private class Pieces(val target: Target, val name: String, val size: Long) {
        var got = 0L
    }

    private val one = Dispatchers.IO.limitedParallelism(1) // the pieces of a file stay in order
    private val pieces = mutableMapOf<String, Pieces>() // only touched on [one]

    /**
     * What the script in [Desk] says: a JSON object that starts something, or "<id> <base64>", the next piece of
     * a file. [next] asks the page for the piece after it.
     */
    fun heard(raw: String, next: (String) -> Unit) {
        if (!raw.startsWith("{")) return piece(raw.substringBefore(' '), raw.substringAfter(' ', ""), next)
        val message = try {
            JSONObject(raw)
        } catch (_: JSONException) {
            return
        }
        val name = message.optString("name")
        when (message.optString("do")) {
            "url" -> fetch(message.optString("url"), name, null)
            "form" -> fetch(message.optString("url"), "", message.optString("body"))
            "blob" -> start(message.optString("id"), name, message.optLong("size", -1), next)
            "stop" -> forget(message.optString("id"))
            "data" -> saveDataUrl(message.optString("url"), name)
        }
    }

    /** A file the page wrote into the link itself. */
    private fun saveDataUrl(raw: String, name: String) {
        val parsed = DeskMore.parseDataUrl(raw, name)
        if (parsed == null) {
            say(if (isApp(name)) "This page can't save an app." else NOT_SAVED)
            return
        }
        if (!allowed()) return
        context.app.scope.launch(Dispatchers.IO) {
            var whole = false
            val target = try {
                create(parsed.name)
            } catch (_: IOException) {
                withContext(Dispatchers.Main) { say(NOT_SAVED) }
                return@launch
            } catch (_: SecurityException) {
                withContext(Dispatchers.Main) { say(NOT_SAVED) }
                return@launch
            }
            try {
                target.out.write(parsed.bytes)
                target.out.close()
                target.done()
                whole = true
            } catch (_: IOException) {
                // dropped below
            } finally {
                if (!whole) target.drop()
            }
            withContext(Dispatchers.Main) {
                if (whole) {
                    say("${parsed.name} is in Downloads.")
                    target.uri()?.let { kept(it, type(parsed.name), parsed.name) }
                } else say(NOT_SAVED)
            }
        }
    }

    /** Downloads from the server itself, and from nowhere else. */
    fun fetch(url: String, name: String, form: String?) {
        val path = DeskNav.requestOn(origin, url)
        if (path == null) {
            say("Only files from your own server can be saved.")
            return
        }
        if (!allowed()) return
        val from = api()
        say("Saving to Downloads…")
        // Not tied to the screen: turning to another app must not stop it.
        context.app.scope.launch(Dispatchers.IO) {
            var saved = ""
            var savedUri: Uri? = null
            val error = try {
                from.download(path, form) { given, input ->
                    saved = safeName(name.ifEmpty { given.orEmpty() })
                    val target = create(saved)
                    savedUri = target.uri()
                    var whole = false
                    try {
                        input.copyTo(target.out)
                        target.out.close()
                        target.done()
                        whole = true
                    } finally {
                        if (!whole) target.drop()
                    }
                }
                null
            } catch (e: ApiError) {
                e.message
            } catch (_: SecurityException) {
                NOT_SAVED
            }
            withContext(Dispatchers.Main) {
                if (error == null) {
                    say("$saved is in Downloads.")
                    savedUri?.let { kept(it, type(saved), saved) }
                } else say(error)
            }
        }
    }

    private fun start(id: String, name: String, size: Long, next: (String) -> Unit) {
        if (id.isEmpty() || size < 0) return
        if (isApp(name)) {
            say("This page can't save an app.")
            return
        }
        if (!allowed()) return
        val safe = safeName(name)
        work(id) {
            pieces.remove(id)?.target?.drop?.invoke()
            pieces[id] = Pieces(create(safe), safe, size)
            step(id, next)
        }
    }

    private fun piece(id: String, data: String, next: (String) -> Unit) = work(id) {
        val file = pieces[id] ?: return@work
        val bytes = try {
            Base64.decode(data, Base64.DEFAULT)
        } catch (_: IllegalArgumentException) {
            throw IOException("not base64")
        }
        file.got += bytes.size
        if (bytes.isEmpty() || file.got > file.size) throw IOException("not the size that was said")
        file.target.out.write(bytes)
        step(id, next)
    }

    /** Asks for the next piece, or finishes the file. */
    private suspend fun step(id: String, next: (String) -> Unit) {
        val file = pieces[id] ?: return
        if (file.got < file.size) {
            withContext(Dispatchers.Main) { next(id) }
            return
        }
        file.target.out.close()
        file.target.done()
        pieces.remove(id)
        withContext(Dispatchers.Main) {
            say("${file.name} is in Downloads.")
            file.target.uri()?.let { kept(it, type(file.name), file.name) }
        }
    }

    private fun forget(id: String) = work(id) { throw IOException("stopped by the page") }

    /** The page is gone, so no more pieces come. */
    fun close() {
        context.app.scope.launch(one) {
            pieces.values.forEach { it.target.drop() }
            pieces.clear()
        }
    }

    private fun work(id: String, block: suspend () -> Unit) {
        context.app.scope.launch(one) {
            val ok = try {
                block()
                true
            } catch (_: IOException) {
                false
            } catch (_: SecurityException) {
                false
            }
            if (!ok) {
                pieces.remove(id)?.target?.drop?.invoke()
                withContext(Dispatchers.Main) { say(NOT_SAVED) }
            }
        }
    }

    // ------------------------------------------------------------ the Downloads folder

    /** Before Android 10 the user has to allow it first. */
    private fun allowed(): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) return true
        val may = ContextCompat.checkSelfPermission(context, Manifest.permission.WRITE_EXTERNAL_STORAGE)
        if (may == PackageManager.PERMISSION_GRANTED) return true
        say("Allow saving files, then download it again.")
        askStorage()
        return false
    }

    private fun create(name: String): Target =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) inStore(name) else inFolder(name)

    private fun type(name: String): String =
        MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase())
            ?: "application/octet-stream"

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun inStore(name: String): Target {
        val resolver: ContentResolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, name)
            put(MediaStore.MediaColumns.MIME_TYPE, type(name))
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        val uri: Uri = try {
            resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
        } catch (_: IllegalArgumentException) { // a name or type Android does not take
            null
        } catch (_: IllegalStateException) { // too many files with this name
            null
        } ?: throw IOException("no place in Downloads")
        val drop = {
            resolver.delete(uri, null, null)
            Unit
        }
        val out = try {
            resolver.openOutputStream(uri)
        } catch (e: IOException) {
            drop()
            throw e
        } ?: throw IOException("no place in Downloads")
        return Target(
            out,
            uri = { uri },
            done = {
                resolver.update(uri, ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }, null, null)
                Unit
            },
            drop = {
                closeQuietly(out)
                drop()
            },
        )
    }

    private fun inFolder(name: String): Target {
        @Suppress("DEPRECATION") // the only way before Android 10
        val folder = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        folder.mkdirs()
        val stem = name.substringBeforeLast('.')
        val end = name.removePrefix(stem)
        val file = generateSequence(0) { it + 1 }
            .map { n -> File(folder, if (n == 0) name else "$stem ($n)$end") }
            .first { it.createNewFile() }
        val out = file.outputStream()
        return Target(
            out,
            uri = { null },
            done = { MediaScannerConnection.scanFile(context, arrayOf(file.path), null, null) },
            drop = {
                closeQuietly(out)
                file.delete()
                Unit
            },
        )
    }

    private fun closeQuietly(out: OutputStream) = try {
        out.close()
    } catch (_: IOException) {
        // The file is thrown away anyway.
    }

    private val main = Handler(Looper.getMainLooper())

    private fun say(text: String) {
        main.post { Toast.makeText(context, text, Toast.LENGTH_LONG).show() }
    }

    companion object {
        private const val NOT_SAVED = "The file could not be saved. Check the free space on this phone."
        private const val NAME_MAX = 120
        private val APPS = setOf("apk", "apks", "apkm", "xapk", "aab")

        /** A file name without a folder or characters a phone's storage refuses. */
        fun safeName(name: String): String {
            val plain = name.substringAfterLast('/').substringAfterLast('\\')
                .map { if (it < ' ' || it == '\u007f' || it in ":*?\"<>|") '_' else it }
                .joinToString("").trim().trimStart('.')
            if (plain.length <= NAME_MAX) return plain.ifEmpty { "download" }
            val end = plain.substringAfterLast('.', "").take(10)
            return plain.take(NAME_MAX - end.length - 1) + if (end.isEmpty()) "" else ".$end"
        }

        /** What the page makes itself is never an app to install; the server's own files may be one. */
        fun isApp(name: String): Boolean = safeName(name).trimEnd('.', ' ').substringAfterLast('.', "").lowercase() in APPS
    }
}
