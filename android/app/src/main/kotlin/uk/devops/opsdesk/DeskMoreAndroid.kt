package uk.devops.opsdesk

import android.annotation.SuppressLint
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import android.print.PrintAttributes
import android.print.PrintManager
import android.provider.DocumentsContract
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.widget.FrameLayout
import android.widget.Toast
import androidx.annotation.WorkerThread
import androidx.core.content.IntentCompat
import androidx.core.net.toUri
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.webkit.WebSettingsCompat
import androidx.webkit.WebViewFeature
import java.io.IOException
import org.json.JSONObject

/**
 * Clipboard integration for the WebView:
 * - Writes plain text, marking secrets with `ClipDescription.EXTRA_IS_SENSITIVE` on Android 13+.
 * - Reads plain text (for terminal paste, matching Windows `events_windows.go` permission kind 6).
 * - Clears the clipboard without wiping unrelated text the user copied later.
 */
object DeskMoreClipboard {
    fun write(context: Context, text: String, sensitive: Boolean): Boolean {
        val manager = context.getSystemService(ClipboardManager::class.java) ?: return false
        val clip = ClipData.newPlainText(if (sensitive) "OpsDesk secret" else "OpsDesk", text)
        if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        manager.setPrimaryClip(clip)
        return true
    }

    fun read(context: Context): String? {
        val manager = context.getSystemService(ClipboardManager::class.java) ?: return null
        val clip = manager.primaryClip ?: return null
        if (clip.itemCount == 0) return null
        return clip.getItemAt(0).coerceToText(context)?.toString()
    }

    fun clear(context: Context, expected: String = ""): Boolean {
        val manager = context.getSystemService(ClipboardManager::class.java) ?: return false
        if (expected.isNotEmpty() && read(context) != expected) return false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            manager.clearPrimaryClip()
        } else {
            manager.setPrimaryClip(ClipData.newPlainText("", ""))
        }
        return true
    }
}

/**
 * Full-screen overlay support (`WebChromeClient.onShowCustomView` / `onHideCustomView`)
 * for `<video>` or any element calling `requestFullscreen()`.
 */
class DeskMoreFullScreen(private val activity: Activity) {
    private var customView: View? = null
    private var customCallback: WebChromeClient.CustomViewCallback? = null

    val isShowing: Boolean get() = customView != null

    fun show(view: View, callback: WebChromeClient.CustomViewCallback) {
        if (customView != null) {
            callback.onCustomViewHidden()
            return
        }
        val decor = activity.window?.decorView as? ViewGroup ?: run {
            callback.onCustomViewHidden()
            return
        }
        customView = view
        customCallback = callback
        decor.addView(
            view,
            FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ),
        )
        WindowCompat.getInsetsController(activity.window, decor).apply {
            systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            hide(WindowInsetsCompat.Type.systemBars())
        }
    }

    fun hide() {
        val view = customView ?: return
        val callback = customCallback
        customView = null
        customCallback = null
        val decor = activity.window?.decorView as? ViewGroup
        decor?.removeView(view)
        activity.window?.let { window ->
            WindowCompat.getInsetsController(window, window.decorView)
                .show(WindowInsetsCompat.Type.systemBars())
        }
        callback?.onCustomViewHidden()
    }
}

/** One file discovered when walking a folder picked via `ACTION_OPEN_DOCUMENT_TREE`. */
data class FolderFile(
    val uri: Uri,
    val relativePath: String,
    val mimeType: String,
)

/**
 * Sharing, folder-tree traversal (zero extra dependencies — uses `DocumentsContract`),
 * and incoming Android share sheet helpers.
 */
object DeskMoreFiles {
    /** Builds an `ACTION_OPEN_DOCUMENT_TREE` intent for `<input webkitdirectory>` folder uploads. */
    fun folderPickerIntent(): Intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }

    /**
     * Walks a tree URI returned by `ACTION_OPEN_DOCUMENT_TREE` without needing `androidx.documentfile`.
     * Bounded by [DeskMore.MAX_FOLDER_DEPTH] and [DeskMore.MAX_FOLDER_FILES].
     */
    fun walkTree(resolver: ContentResolver, treeUri: Uri): List<FolderFile> {
        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val out = mutableListOf<FolderFile>()
        fun walk(parentDocId: String, prefix: String, depth: Int) {
            if (depth > DeskMore.MAX_FOLDER_DEPTH || out.size >= DeskMore.MAX_FOLDER_FILES) return
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
            val projection = arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            )
            resolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                val idCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                val nameCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                val mimeCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
                if (idCol < 0 || nameCol < 0 || mimeCol < 0) return
                while (cursor.moveToNext() && out.size < DeskMore.MAX_FOLDER_FILES) {
                    val docId = cursor.getString(idCol) ?: continue
                    val rawName = cursor.getString(nameCol) ?: continue
                    val mime = cursor.getString(mimeCol) ?: "application/octet-stream"
                    val rel = DeskMore.safeRelativeUploadPath(
                        if (prefix.isEmpty()) rawName else "$prefix/$rawName",
                    ) ?: continue
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        walk(docId, rel, depth + 1)
                    } else {
                        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                        out.add(FolderFile(docUri, rel, mime))
                    }
                }
            }
        }
        walk(rootDocId, "", 0)
        return out
    }

    /** Extracts validated incoming `content:` URIs from `ACTION_SEND` / `ACTION_SEND_MULTIPLE`. */
    fun readIncomingShares(intent: Intent, ownPackageName: String): List<SharedEntry> {
        val uris: List<Uri> = when (intent.action) {
            Intent.ACTION_SEND -> listOfNotNull(
                IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java),
            )
            Intent.ACTION_SEND_MULTIPLE -> IntentCompat.getParcelableArrayListExtra(
                intent,
                Intent.EXTRA_STREAM,
                Uri::class.java,
            ).orEmpty()
            else -> emptyList()
        }
        return uris
            .take(DeskMore.MAX_SHARED_FILES)
            .filter { DeskMore.isAllowedSharedUri(it.toString(), ownPackageName) }
            .map { uri ->
                val rawName = uri.lastPathSegment.orEmpty().ifEmpty { "shared-file" }
                SharedEntry(
                    uriString = uri.toString(),
                    mimeType = intent.type ?: "application/octet-stream",
                    displayName = DeskFiles.safeName(rawName),
                )
            }
    }

    /** Asks the other app for the file; it can refuse, or be gone. */
    @WorkerThread
    fun readable(context: Context, file: Uri): Boolean = try {
        context.contentResolver.openInputStream(file)?.use { true } ?: false
    } catch (_: IOException) {
        false
    } catch (_: RuntimeException) { // SecurityException, or whatever the other app throws
        false
    }

    /** Shares a saved file (`content:` URI only) via Android's share sheet. */
    fun shareFile(context: Context, uri: Uri, mimeType: String, title: String = "Share file"): Boolean {
        if (!uri.scheme.equals("content", ignoreCase = true)) return false
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mimeType.ifBlank { "application/octet-stream" }
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return try {
            context.startActivity(Intent.createChooser(send, title).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }

    /** Shares plain text / link via Android's share sheet. */
    fun shareText(context: Context, title: String, text: String, url: String): Boolean {
        val combined = listOf(text.trim(), url.trim()).filter { it.isNotEmpty() }.joinToString("\n")
        if (combined.isEmpty()) return false
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            if (title.isNotBlank()) putExtra(Intent.EXTRA_SUBJECT, title)
            putExtra(Intent.EXTRA_TEXT, combined)
        }
        return try {
            context.startActivity(Intent.createChooser(send, title.ifBlank { "Share" }).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }

    /** Opens a saved `content:` URI (for example a PDF or image) in another Android app. */
    fun openFile(context: Context, uri: Uri, mimeType: String): Boolean {
        if (!uri.scheme.equals("content", ignoreCase = true)) return false
        val view = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, mimeType.ifBlank { "*/*" })
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return try {
            context.startActivity(view)
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }
}

/**
 * High-level WebView enhancements: printing, wake lock, WebAuthn configuration, external intents,
 * and handling validated `opsdeskMore` messages.
 */
object DeskMoreWeb {
    fun setKeepScreenOn(activity: Activity, on: Boolean) {
        activity.runOnUiThread {
            if (on) {
                activity.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            } else {
                activity.window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            }
        }
    }

    fun print(activity: Activity, webView: WebView, jobName: String = "OpsDesk") {
        val manager = activity.getSystemService(PrintManager::class.java) ?: run {
            Toast.makeText(activity, "Printing is not available on this phone.", Toast.LENGTH_LONG).show()
            return
        }
        val adapter = webView.createPrintDocumentAdapter(jobName)
        manager.print(jobName, adapter, PrintAttributes.Builder().build())
    }

    /**
     * Enables Android WebView WebAuthn ONLY when the server has a publicly trusted HTTPS hostname.
     * For self-signed/pinned servers it leaves WebAuthn disabled and reports [WebAuthnMode.BLOCKED_SELF_SIGNED].
     */
    @SuppressLint("RequiresFeature") // guarded by WebViewFeature.isFeatureSupported
    fun applyWebAuthn(
        settings: WebSettings,
        origin: String,
        pin: String?,
        hasAssetLinks: Boolean = false,
    ): WebAuthnMode {
        val supported = WebViewFeature.isFeatureSupported(WebViewFeature.WEB_AUTHENTICATION)
        val mode = DeskMore.webAuthnMode(origin, pin, supported, hasAssetLinks)
        if (!supported) return mode
        when (mode) {
            WebAuthnMode.ELIGIBLE_FOR_APP ->
                WebSettingsCompat.setWebAuthenticationSupport(settings, WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_FOR_APP)
            WebAuthnMode.ELIGIBLE_FOR_BROWSER ->
                WebSettingsCompat.setWebAuthenticationSupport(settings, WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_FOR_BROWSER)
            WebAuthnMode.BLOCKED_SELF_SIGNED,
            WebAuthnMode.BLOCKED_NOT_HOSTNAME,
            WebAuthnMode.UNSUPPORTED,
            -> WebSettingsCompat.setWebAuthenticationSupport(settings, WebSettingsCompat.WEB_AUTHENTICATION_SUPPORT_NONE)
        }
        return mode
    }

    /** Launches `http`, `https`, `mailto`, or `tel` links outside the app after a user tap. */
    fun openExternal(activity: Activity, raw: String): Boolean {
        val intent = Intent(Intent.ACTION_VIEW, raw.trim().toUri()).apply {
            if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) {
                addCategory(Intent.CATEGORY_BROWSABLE)
            }
        }
        return try {
            activity.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(activity, "No app on this phone can open that link.", Toast.LENGTH_LONG).show()
            false
        }
    }

    /** Handles one message from the `opsdeskMore` WebMessageListener. */
    fun handle(
        activity: Activity,
        webView: WebView,
        raw: String,
        reply: (String) -> Unit,
    ) {
        when (val msg = DeskMore.parseMessage(raw) ?: return) {
            is DeskMoreMessage.ClipboardWrite -> DeskMoreClipboard.write(activity, msg.text, msg.sensitive)
            is DeskMoreMessage.ClipboardRead -> {
                val text = DeskMoreClipboard.read(activity)
                val out = JSONObject()
                    .put("id", msg.id)
                    .put("ok", text != null)
                    .put("text", text.orEmpty())
                reply(out.toString())
            }
            is DeskMoreMessage.ClipboardClear -> DeskMoreClipboard.clear(activity, msg.expected)
            is DeskMoreMessage.WakeLock -> setKeepScreenOn(activity, msg.on)
            DeskMoreMessage.Print -> activity.runOnUiThread { print(activity, webView) }
            DeskMoreMessage.PickFolder -> Unit // not offered to the page yet
            is DeskMoreMessage.ShareText -> DeskMoreFiles.shareText(activity, msg.title, msg.text, msg.url)
        }
    }

    /**
     * Document-start JS snippet bridging capabilities that Android WebView lacks or restricts:
     * `data:` URL downloads, `window.open` routing for same-origin terminal/file downloads,
     * `window.print()`, `navigator.wakeLock`, clipboard read/sensitive-write fallback,
     * and `navigator.share`.
     *
     * Requires the `opsdeskMore` WebMessageListener registered for the exact server origin.
     */
    val SCRIPT: String = """
        (() => {
          const more = window.opsdeskMore, files = window.opsdeskFiles;
          if (!more || window !== window.top || !location.pathname.startsWith("/desktop/")) return;
          const post = (obj) => more.postMessage(JSON.stringify(obj));

          // Reply map for async clipboard reads.
          const clipWait = new Map();
          let clipSeq = 0;
          more.addEventListener("message", (e) => {
            try {
              const msg = JSON.parse(e.data);
              const fn = clipWait.get(msg.id);
              if (!fn) return;
              clipWait.delete(msg.id);
              fn(msg);
            } catch {}
          });

          // data: URL downloads (Desk.SCRIPT only handles blob: and /api/v1/files/).
          if (files) {
            const isDataFile = (a) => a && a.hasAttribute("download") &&
              typeof a.getAttribute("href") === "string" && a.href.startsWith("data:");
            const origClick = HTMLAnchorElement.prototype.click;
            HTMLAnchorElement.prototype.click = function () {
              if (isDataFile(this)) {
                files.postMessage(JSON.stringify({ do: "data", url: this.href, name: this.download }));
                return;
              }
              return origClick.call(this);
            };
            addEventListener("click", (e) => {
              const a = !e.defaultPrevented && e.target instanceof Element && e.target.closest("a[href]");
              if (!isDataFile(a)) return;
              e.preventDefault();
              files.postMessage(JSON.stringify({ do: "data", url: a.href, name: a.download }));
            });
          }

          // window.open: keep /app/terminal inside /desktop/, hand /api/v1/files/ to DeskFiles.
          const origOpen = window.open;
          window.open = function (url, target, features) {
            if (url != null) {
              try {
                const u = new URL(String(url), location.href);
                if (u.origin === location.origin) {
                  if (u.pathname === "/app/terminal") {
                    location.assign("/desktop/app/terminal" + u.search);
                    return window;
                  }
                  if (u.pathname.startsWith("/api/v1/files/") && files) {
                    files.postMessage(JSON.stringify({ do: "url", url: u.href, name: "" }));
                    return null;
                  }
                }
              } catch {}
            }
            return origOpen ? origOpen.call(window, url, target, features) : null;
          };

          // Printing via Android PrintManager.
          window.print = () => post({ action: "print" });

          // Keep-screen-on Wake Lock polyfill.
          if (!navigator.wakeLock) {
            Object.defineProperty(navigator, "wakeLock", {
              value: {
                request: async () => {
                  post({ action: "wakeLock", on: true });
                  return {
                    released: false,
                    type: "screen",
                    release: async () => { post({ action: "wakeLock", on: false }); },
                  };
                },
              },
            });
          }

          // Clipboard read/write bridge fallback (for terminal paste and Android 13+ sensitive flag).
          const nativeClip = navigator.clipboard;
          const readClip = () => new Promise((resolve, reject) => {
            const id = String(++clipSeq);
            clipWait.set(id, (msg) => msg.ok ? resolve(msg.text) : reject(new DOMException("Clipboard empty", "NotAllowedError")));
            post({ action: "clipRead", id });
          });
          if (nativeClip) {
            // The WebView has readText, but always refuses it. As on Windows: only right after a tap or a key.
            Object.defineProperty(nativeClip, "readText", { configurable: true, value: () =>
              navigator.userActivation?.isActive ? readClip() : Promise.reject(new DOMException("No tap", "NotAllowedError")) });
          } else {
            const clip = {
              writeText: async (text) => { post({ action: "clipWrite", text: String(text ?? ""), sensitive: false }); },
              readText: readClip,
            };
            Object.defineProperty(navigator, "clipboard", { value: clip, configurable: true });
          }

          // Web Share API fallback.
          if (typeof navigator.share !== "function") {
            Object.defineProperty(navigator, "share", {
              value: async (data) => {
                post({
                  action: "share",
                  title: String(data?.title ?? ""),
                  text: String(data?.text ?? ""),
                  url: String(data?.url ?? ""),
                });
              },
            });
          }
        })();
    """.trimIndent()
}
