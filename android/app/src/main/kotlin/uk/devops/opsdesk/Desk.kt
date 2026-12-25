package uk.devops.opsdesk

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.net.http.SslCertificate
import android.net.http.SslError
import android.os.Build
import android.os.SystemClock
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.JsPromptResult
import android.webkit.JsResult
import android.webkit.RenderProcessGoneDetail
import android.webkit.ServiceWorkerController
import android.webkit.SslErrorHandler
import android.webkit.URLUtil
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import androidx.activity.result.ActivityResult
import androidx.annotation.ChecksSdkIntAtLeast
import androidx.core.net.toUri
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.isInvisible
import androidx.webkit.JavaScriptReplyProxy
import androidx.webkit.WebMessageCompat
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import java.io.ByteArrayInputStream
import java.io.IOException
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The session cookie as the screens have it. */
object DeskCookies {
    /** Null when there is none, or no WebView at all on this phone. */
    private fun manager(): CookieManager? = try {
        CookieManager.getInstance()
    } catch (_: RuntimeException) { // how Android says that the WebView is missing or switched off
        null
    }

    fun get(origin: String): String? = manager()?.getCookie(origin)?.split(';')
        ?.map { it.trim() }?.firstOrNull { it.startsWith("${Api.COOKIE}=") }?.substringAfter('=')?.ifEmpty { null }

    /** Someone signed in with an older version of this app stays signed in. */
    fun seed(origin: String, cookie: String?) {
        val manager = manager() ?: return
        if (cookie == null || get(origin) != null) return
        manager.setCookie(origin, "${Api.COOKIE}=$cookie; Path=/; Max-Age=43200; Secure; HttpOnly; SameSite=Lax")
        manager.flush()
    }

    suspend fun clear() {
        val manager = manager() ?: return
        WebStorage.getInstance().deleteAllData()
        suspendCoroutine<Unit> { done -> manager.removeAllCookies { done.resume(Unit) } }
        manager.flush()
    }
}

/** What [Desk] asks of the window it is in. */
interface DeskWindow {
    val activity: Activity
    fun pickFiles(intent: Intent)

    /** Back with nothing left to close: the phone's home screen, with the app still open behind it. */
    fun leave()

    fun askStorage()

    /** The app is open and in front, and was just touched. */
    fun mayUsePasskey(): Boolean
}

/**
 * The WebView with the Windows app's screens. They come from the app itself, at <server>/desktop/; only what
 * they ask the server for goes over the network.
 */
class Desk(private val window: DeskWindow, private val model: MainViewModel) {
    private val fullScreen = DeskMoreFullScreen(window.activity)
    private var view: WebView? = null
    private var files: DeskFiles? = null
    private var page: JavaScriptReplyProxy? = null
    private var ready = false
    private var offered = emptyList<Uri>()
    private var place: String? = null
    private var picking: ValueCallback<Array<Uri>>? = null
    private var passkeys: PasskeyDesk? = null
    private var question: AlertDialog? = null
    private var covered = false
    private var locked = false
    private var adding = false

    /** The WebView can show the screens; an old one can't talk to them safely. */
    fun works(): Boolean = WebViewCompat.getCurrentWebViewPackage(window.activity) != null &&
        WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER) &&
        WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)

    /** A new page for [server], at [at] when it was open there before. */
    fun open(server: Server, at: String?): WebView {
        val new = WebView(window.activity)
        new.isInvisible = locked
        files?.close()
        passkeys?.cancel()
        passkeys = null
        view = new
        ready = false
        page = null
        val own = DeskFiles(window.activity.applicationContext, server.address, model::apiOrNew, window::askStorage, ::kept)
        files = own
        new.layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
        new.setBackgroundColor(DeskBridge.colour(model.ui.value.scheme))
        // The window around it already leaves room for the bars and the keyboard.
        ViewCompat.setOnApplyWindowInsetsListener(new) { _, _ -> WindowInsetsCompat.CONSUMED }
        lock(new)
        connect(new, server.address, own)
        offerPasskeys(new, server)
        new.webViewClient = Client(server)
        new.webChromeClient = Chrome()
        // A tap on a file is caught by the script; this is for what the server itself sends as one.
        new.setDownloadListener { url, _, disposition, type, _ ->
            val name = Api.fileName(disposition) ?: URLUtil.guessFileName(url, disposition, type)
            own.fetch(url, name, null)
        }
        new.loadUrl(at ?: "${server.address}/desktop/")
        return new
    }

    fun close(old: WebView) {
        if (view === old) {
            files?.close()
            files = null
            passkeys?.cancel()
            passkeys = null
            closeQuestion()
            DeskMoreWeb.setKeepScreenOn(window.activity, false)
            view = null
            page = null
            ready = false
            model.heard(DeskMessage.Busy(false)) // it can't say so itself any more
        }
        old.destroy()
    }

    @SuppressLint("SetJavaScriptEnabled") // the app's own screens
    private fun lock(view: WebView) {
        WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)
        view.clearSslPreferences() // the accepted certificate is looked at again
        with(view.settings) {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false) // a link for a new window arrives at shouldOverrideUrlLoading
            setGeolocationEnabled(false)
        }
        CookieManager.getInstance().setAcceptThirdPartyCookies(view, false)
        // Service workers would get around Client below. The screens have none.
        ServiceWorkerController.getInstance().serviceWorkerWebSettings.blockNetworkLoads = true
    }

    @SuppressLint("RequiresFeature") // works() has been asked before
    private fun connect(view: WebView, origin: String, files: DeskFiles) {
        val here = setOf(origin)
        WebViewCompat.addWebMessageListener(view, "opsdeskHost", here) { from, sent, _, isMainFrame, reply ->
            val message = text(from, sent, isMainFrame, origin)?.let(DeskBridge::parse)
            if (message != null) {
                page = reply
                model.heard(message)
            }
        }
        WebViewCompat.addWebMessageListener(view, "opsdeskFiles", here) { from, sent, _, isMainFrame, reply ->
            text(from, sent, isMainFrame, origin)?.let { raw -> files.heard(raw) { reply.postMessage(it) } }
        }
        WebViewCompat.addWebMessageListener(view, "opsdeskMore", here) { from, sent, _, isMainFrame, reply ->
            text(from, sent, isMainFrame, origin)?.takeIf { !locked || DeskMore.whileLocked(it) }?.let { raw ->
                DeskMoreWeb.handle(window.activity, view, raw) { reply.postMessage(it) }
            }
        }
        WebViewCompat.addDocumentStartJavaScript(view, SCRIPT, here)
        WebViewCompat.addDocumentStartJavaScript(view, DeskMoreWeb.SCRIPT, here)
        if (FOLDERS) WebViewCompat.addDocumentStartJavaScript(view, "window.opsdeskFolders = true;", here)
    }

    /** The app is the page's browser and authenticator, or the page sees that there are no passkeys here, and why. */
    @SuppressLint("RequiresFeature") // works() has been asked before
    private fun offerPasskeys(view: WebView, server: Server) {
        val origin = server.address
        val here = setOf(origin)
        val host = PasskeyRules.host(origin)
        val why = PasskeyRules.why(origin, server.pin, Build.VERSION.SDK_INT)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && host != null && why == null) {
            val own = PasskeyDesk(window.activity, origin, host, { !locked && !covered && window.mayUsePasskey() }, ::tellPerson)
            passkeys = own
            WebViewCompat.addWebMessageListener(view, "opsdeskPasskey", here) { from, sent, _, isMainFrame, reply ->
                text(from, sent, isMainFrame, origin)?.let { raw -> own.heard(raw) { reply.postMessage(it) } }
            }
            WebViewCompat.addDocumentStartJavaScript(view, PasskeyPage.SCRIPT, here)
        } else {
            WebViewCompat.addDocumentStartJavaScript(view, PasskeyPage.off(why.orEmpty()), here)
        }
    }

    private fun text(from: WebView, message: WebMessageCompat, isMainFrame: Boolean, origin: String): String? {
        if (!isMainFrame || from !== view || message.type != WebMessageCompat.TYPE_STRING) return null
        return message.data.takeIf { DeskNav.mayTalk(origin, from.url.orEmpty()) }
    }

    /** Tells the page something; a page that has not spoken yet asks for it by itself. */
    @SuppressLint("RequiresFeature") // without it there is no page
    fun tell(message: String) {
        page?.postMessage(message)
    }

    /** Opens a place from a notification, without loading the page again. */
    fun go(to: String) {
        val now = view
        if (now == null || !ready) {
            place = to
        } else if (DeskBridge.knownPlace(to)) { // so there is nothing to escape in it
            now.evaluateJavascript("window.location.hash = \"$to\";", null)
        }
    }

    /** Opens the server's own window for adding a passkey, which asks for the password and code. */
    fun addPasskey() {
        val now = view
        if (now == null || !ready) {
            adding = true
        } else {
            now.evaluateJavascript(ADD_PASSKEY, null)
        }
    }

    /** Closes what is on top: a video, then a window or the search in the page, then the page itself, then the app. */
    fun back() {
        val now = view
        when {
            fullScreen.isShowing -> fullScreen.hide()
            now == null -> window.leave()
            else -> now.evaluateJavascript(CLOSE_TOP) { closed ->
                when {
                    now !== view || locked || closed == "true" -> Unit
                    now.canGoBack() -> now.goBack()
                    else -> window.leave()
                }
            }
        }
    }

    /** At once, before anything is drawn again: nothing of the page may be seen, touched or read out. */
    fun lockAway() {
        locked = true
        passkeys?.cancel()
        closeQuestion()
        fullScreen.hide()
        view?.isInvisible = true
    }

    /** While a native page lies over it, a screen reader must not read this one, and nothing is typed into it. */
    fun cover(byPage: Boolean, byLock: Boolean) {
        covered = byPage
        if (byLock) lockAway() else locked = false
        val now = view ?: return
        now.isInvisible = byLock
        val on = byPage || byLock
        now.importantForAccessibility =
            if (on) View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS else View.IMPORTANT_FOR_ACCESSIBILITY_AUTO
        if (on) now.clearFocus()
    }

    /** A saved download: open it, or hand it to another app. */
    private fun kept(file: Uri, type: String, name: String) {
        val activity = window.activity
        if (locked || activity.isFinishing || activity.isDestroyed) return // the file is in Downloads either way
        closeQuestion()
        question = AlertDialog.Builder(activity)
            .setTitle(name)
            .setMessage("Saved in Downloads.")
            .setPositiveButton("Open") { _, _ ->
                if (!DeskMoreFiles.openFile(activity, file, type)) model.say("No app on this phone can open this file.")
            }
            .setNeutralButton("Share") { _, _ ->
                if (!DeskMoreFiles.shareFile(activity, file, type, "Share $name")) model.say("No app on this phone can share this file.")
            }
            .setNegativeButton("Close", null)
            .show()
    }

    /** Files another app shares with this one. They wait until the user taps "Upload files" where they want them. */
    fun offer(files: List<Uri>) {
        window.activity.app.scope.launch(Dispatchers.Main) {
            // Without the other app's leave to read it, a file would arrive empty.
            val open = withContext(Dispatchers.IO) { files.filter { DeskMoreFiles.readable(window.activity, it) } }
            offered = open
            if (open.isEmpty()) {
                model.say("The other app did not let OpsDesk VPN read what you shared.")
                return@launch
            }
            model.open(DeskBridge.FILES)
            val left = if (open.size < files.size) " ${files.size - open.size} could not be read." else ""
            model.say("${if (open.size == 1) "1 file is" else "${open.size} files are"} ready. Open a folder and tap Upload files.$left")
        }
    }

    /** Android's window for a question of the page or a word from the app. Locking the app answers it with [no]. */
    private fun ask(message: String, no: () -> Unit, input: EditText? = null, choice: Boolean = true, yes: () -> Unit) {
        val activity = window.activity
        if (locked || activity.isFinishing || activity.isDestroyed) {
            no()
            return
        }
        closeQuestion()
        val builder = AlertDialog.Builder(activity).setMessage(message)
            .setPositiveButton("OK") { _, _ -> yes() }
            .setOnCancelListener { no() }
        if (choice) builder.setNegativeButton("Cancel") { _, _ -> no() }
        if (input != null) builder.setView(input)
        question = builder.show()
    }

    private fun closeQuestion() {
        question?.takeIf { it.isShowing }?.cancel()
        question = null
    }

    private fun tellPerson(message: String) = ask(message, no = {}, choice = false) {}

    fun picked(result: ActivityResult) {
        val data = result.data.takeIf { result.resultCode == Activity.RESULT_OK }
        val clip = data?.clipData
        val found = if (clip != null) (0 until clip.itemCount).mapNotNull { clip.getItemAt(it).uri } else listOfNotNull(data?.data)
        // Only another app's files: never a path, or something of this app itself.
        val mine = window.activity.packageName
        val files = found.filter { it.scheme == "content" && it.authority?.startsWith(mine) == false }
        picking?.onReceiveValue(files.toTypedArray().ifEmpty { null })
        picking = null
    }

    private fun openOutside(address: Uri) {
        try {
            window.activity.startActivity(Intent(Intent.ACTION_VIEW, address).addCategory(Intent.CATEGORY_BROWSABLE))
        } catch (_: ActivityNotFoundException) {
            model.say("There is no browser on this phone to open that link.")
        }
    }

    private inner class Client(private val server: Server) : WebViewClient() {
        private val origin = server.address
        private val assets = window.activity.applicationContext.assets
        private val gate = server.pin?.let { pin -> PinGate({ PinGate.handshake(origin, pin) }, { SystemClock.elapsedRealtime() }) }

        // Called on a thread of the WebView, not on the main one.
        override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
            val url = request.url.toString()
            val scheme = request.url.scheme?.lowercase()
            if (scheme == "blob" || scheme == "data") return null // made by the page itself
            val path = DeskNav.pathOn(origin, url) ?: return answer(DeskFilesServed.refused())
            if (!path.startsWith("/desktop/")) {
                if (!DeskNav.forServer(path)) return answer(DeskFilesServed.refused())
                val seen = gate?.ask() ?: return null
                if (seen == PinGate.Seen.Accepted) return null
                if (seen is PinGate.Seen.Refused) view.post { if (view === this@Desk.view) model.refused(seen.sha256) }
                return answer(PinGate.instead(request.requestHeaders["Accept"]))
            }
            return answer(DeskFilesServed.resolve(request.method, path, ::read))
        }

        private fun read(file: String): ByteArray? = try {
            assets.open("desktop/$file").use { it.readBytes() }
        } catch (_: IOException) {
            null
        }

        private fun answer(a: DeskFilesServed.Answer) =
            WebResourceResponse(a.mime, a.charset, a.status, a.reason, a.headers, ByteArrayInputStream(a.body))

        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            if (!request.isForMainFrame) return true
            val url = request.url.toString()
            when (DeskMore.classifySameOriginWindow(origin, url)) {
                SameOriginWindowAction.IN_APP_TERMINAL ->
                    // Its own address in the app is where the page already may be: nothing to rewrite then.
                    DeskMore.rewriteTerminalUrl(origin, url)?.takeIf { it != url }?.let { terminal ->
                        view.post { view.loadUrl(terminal) }
                        return true
                    }
                SameOriginWindowAction.DOWNLOAD -> {
                    files?.fetch(url, "", null)
                    return true
                }
                SameOriginWindowAction.EXTERNAL_BROWSER -> {
                    if (request.hasGesture()) openOutside(request.url)
                    return true
                }
                else -> Unit
            }
            return when (DeskNav.mainFrame(origin, url)) {
                DeskNav.Verdict.ALLOW -> false
                DeskNav.Verdict.DESKTOP -> {
                    view.post { view.loadUrl("$origin/desktop/") }
                    true
                }
                DeskNav.Verdict.REFUSE -> {
                    if (DeskMore.mayOpenOutside(origin, url, request.hasGesture())) DeskMoreWeb.openExternal(window.activity, url)
                    true
                }
            }
        }

        override fun onPageStarted(view: WebView, url: String, favicon: Bitmap?) {
            ready = false
            // A form's answer can lead here without asking shouldOverrideUrlLoading.
            if (DeskNav.mainFrame(origin, url) == DeskNav.Verdict.DESKTOP) view.post { view.loadUrl("$origin/desktop/") }
        }

        override fun onPageFinished(view: WebView, url: String) {
            if (view !== this@Desk.view || !DeskNav.mayTalk(origin, url)) return
            ready = true
            place?.let {
                place = null
                go(it)
            }
            if (adding) {
                adding = false
                addPasskey()
            }
        }

        override fun doUpdateVisitedHistory(view: WebView, url: String, isReload: Boolean) {
            if (view === this@Desk.view) model.moved(url.takeIf { DeskNav.mayTalk(origin, it) })
        }

        override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
            if (request.isForMainFrame && view === this@Desk.view) model.pageFailed(Api.UNREACHABLE)
        }

        @SuppressLint("WebViewClientOnReceivedSslError") // goes on only for the certificate the user accepted
        override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
            val leaf = leaf(error.certificate)
            if (DeskNav.accepts(origin, error.url, server.pin, leaf)) {
                handler.proceed()
                return
            }
            handler.cancel()
            if (view === this@Desk.view && DeskNav.sameOrigin(origin, error.url)) model.refused(leaf?.let(Tls::fingerprint))
        }

        override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
            if (view === this@Desk.view) model.crashed()
            return true // without this Android ends the whole app, and with it the VPN
        }
    }

    private inner class Chrome : WebChromeClient() {
        // Most screens have their own dialogs; Passwords asks this way before it deletes. Camera, microphone and
        // location are refused by not answering for them: that is what WebChromeClient itself does.
        override fun onJsAlert(view: WebView, url: String, message: String, result: JsResult): Boolean {
            ask(message, result::cancel, choice = false) { result.confirm() }
            return true
        }

        override fun onJsConfirm(view: WebView, url: String, message: String, result: JsResult): Boolean {
            ask(message, result::cancel) { result.confirm() }
            return true
        }

        override fun onJsPrompt(
            view: WebView,
            url: String,
            message: String,
            defaultValue: String?,
            result: JsPromptResult,
        ): Boolean {
            val input = EditText(window.activity)
            input.setText(defaultValue.orEmpty())
            input.setSelection(input.text.length)
            ask(message, result::cancel, input) { result.confirm(input.text.toString()) }
            return true
        }

        override fun onShowCustomView(shown: View, callback: CustomViewCallback) =
            if (locked) callback.onCustomViewHidden() else fullScreen.show(shown, callback)

        override fun onHideCustomView() = fullScreen.hide()

        override fun onJsBeforeUnload(view: WebView, url: String, message: String, result: JsResult): Boolean {
            result.confirm()
            return true
        }

        override fun onShowFileChooser(view: WebView, chosen: ValueCallback<Array<Uri>>, wanted: FileChooserParams): Boolean {
            picking?.onReceiveValue(null)
            picking = null
            val types = wanted.acceptTypes.orEmpty().flatMap { it.split(',') }.map { it.trim() }.filter { it.isNotEmpty() }
            val shared = offered
            val several = wanted.mode == FileChooserParams.MODE_OPEN_MULTIPLE
            if (shared.isNotEmpty() && several && types.isEmpty()) {
                offered = emptyList()
                chosen.onReceiveValue(shared.toTypedArray())
                return true
            }
            picking = chosen
            if (FOLDERS && wanted.mode == FileChooserParams.MODE_OPEN_FOLDER) {
                try {
                    window.pickFiles(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE))
                } catch (_: ActivityNotFoundException) {
                    picking = null
                    chosen.onReceiveValue(null)
                    model.say("There is no app on this phone to choose a folder.")
                }
                return true
            }
            val intent = Intent(Intent.ACTION_GET_CONTENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, several)
            // Endings like .kdbx mean nothing to Android: then every file can be chosen.
            if (types.isNotEmpty() && types.all { '/' in it }) intent.putExtra(Intent.EXTRA_MIME_TYPES, types.toTypedArray())
            try {
                window.pickFiles(intent)
            } catch (_: ActivityNotFoundException) {
                picking = null
                chosen.onReceiveValue(null)
                model.say("There is no app on this phone to choose a file with.")
            }
            return true
        }
    }

    private companion object {
        /** Android itself can hand a page a whole folder. */
        @get:ChecksSdkIntAtLeast(api = 37)
        val FOLDERS get() = Build.VERSION.SDK_INT >= 37

        /** Asks the page's topmost window to close, the way Escape does: one that is busy stays. True when there was one. */
        private const val CLOSE_TOP = "(function(){var d=[].slice.call(document.querySelectorAll('dialog[open]')).pop();" +
            "if(!d)return false;if(d.dispatchEvent(new Event('cancel',{cancelable:true})))d.close();return true})()"

        /** As openPage in frontend/desktop/nav.ts; frontend/desktop/screens/security opens the window. */
        const val ADD_PASSKEY = "history.pushState(null, '', '/desktop/app/settings/security?add=passkey');" +
            "dispatchEvent(new PopStateEvent('popstate'));"

        fun leaf(cert: SslCertificate): X509Certificate? {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) return cert.x509Certificate
            val bytes = SslCertificate.saveState(cert)?.getByteArray("x509-certificate") ?: return null
            return try {
                CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(bytes)) as? X509Certificate
            } catch (_: CertificateException) {
                null
            }
        }

        /**
         * Runs before the page's own scripts. It gives the page the object the Windows app gives it
         * (frontend/desktop/bridge.ts), and hands downloads to [DeskFiles]: a WebView can't save what the page made
         * itself, and forgets the name or the form of the rest.
         */
        val SCRIPT = """
            (() => {
              const host = window.opsdeskHost, files = window.opsdeskFiles;
              if (!host || !files || window !== window.top || !location.pathname.startsWith("/desktop/")) return;
              const chrome = window.chrome || {};
              if (!window.chrome) Object.defineProperty(window, "chrome", { value: chrome });
              Object.defineProperty(chrome, "webview", { value: Object.freeze({
                postMessage: (data) => host.postMessage(String(data)),
                addEventListener: (type, fn) => host.addEventListener(type, fn),
                removeEventListener: (type, fn) => host.removeEventListener(type, fn),
              }) });

              const blobs = new Map(), waiting = new Map();
              const make = URL.createObjectURL, revoke = URL.revokeObjectURL;
              URL.createObjectURL = (from) => {
                const url = make.call(URL, from);
                if (from instanceof Blob) blobs.set(url, from);
                return url;
              };
              URL.revokeObjectURL = (url) => { blobs.delete(url); revoke.call(URL, url); };

              const say = (what) => files.postMessage(JSON.stringify(what));
              files.addEventListener("message", (e) => { const next = waiting.get(e.data); if (next) next(); });
              const PIECE = 384 * 1024;
              let last = 0;
              const sendBlob = (blob, name) => {
                const id = String(++last);
                let at = 0;
                waiting.set(id, async () => {
                  try {
                    const bytes = new Uint8Array(await blob.slice(at, at + PIECE).arrayBuffer());
                    at += bytes.length;
                    if (at >= blob.size) waiting.delete(id);
                    let text = "";
                    for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
                    files.postMessage(id + " " + btoa(text));
                  } catch {
                    waiting.delete(id);
                    say({ do: "stop", id });
                  }
                });
                if (!blob.size) waiting.delete(id);
                say({ do: "blob", id, name, size: blob.size });
              };
              const save = (a) => {
                const blob = blobs.get(a.href);
                if (blob) sendBlob(blob, a.download);
                else say({ do: "url", url: a.href, name: a.download });
              };
              const isFile = (a) => !a.href.startsWith("data:") && (a.hasAttribute("download") ||
                (a.origin === location.origin && a.pathname.startsWith("/api/v1/files/")));

              const click = HTMLAnchorElement.prototype.click;
              HTMLAnchorElement.prototype.click = function () { if (isFile(this)) save(this); else click.call(this); };
              addEventListener("click", (e) => {
                const a = !e.defaultPrevented && e.target instanceof Element && e.target.closest("a[href]");
                if (!a || !isFile(a)) return;
                e.preventDefault();
                save(a);
              });

              const submit = HTMLFormElement.prototype.submit;
              HTMLFormElement.prototype.submit = function () {
                const to = new URL(this.getAttribute("action") || "", location.href);
                if (to.origin !== location.origin || !to.pathname.startsWith("/api/v1/files/")) return submit.call(this);
                say({ do: "form", url: to.href, body: new URLSearchParams(new FormData(this)).toString() });
              };
            })();
        """.trimIndent()
    }
}
