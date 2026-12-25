package uk.devops.opsdesk

import java.net.URLDecoder
import java.util.Base64
import java.util.Locale

/** Parsed `data:` download from a page anchor or script. */
data class DataDownload(
    val name: String,
    val mimeType: String,
    val bytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DataDownload) return false
        return name == other.name && mimeType == other.mimeType && bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int {
        var result = name.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + bytes.contentHashCode()
        return result
    }
}

/** How a same-origin `target="_blank"` or `window.open` request should be handled on Android. */
enum class SameOriginWindowAction {
    /** Load `/app/terminal?...` as `/desktop/app/terminal?...` inside the WebView instead of dropping back to `/desktop/`. */
    IN_APP_TERMINAL,

    /** Download `/api/v1/files/...` through `DeskFiles` instead of dropping it. */
    DOWNLOAD,

    /** Open public invite or standalone pages in the phone's browser (matches Windows `nav.NewWindow`). */
    EXTERNAL_BROWSER,

    /** Load the server's `/app/...` screen under `/desktop/`. */
    IN_APP_DESKTOP,

    /** Load another allowed path inside the WebView. */
    IN_APP,

    /** Refuse the request. */
    REFUSE,
}

/** Eligibility result for `WebSettingsCompat.setWebAuthenticationSupport` on the current server. */
enum class WebAuthnMode {
    /** The WebView package or device does not advertise `WEB_AUTHENTICATION`. */
    UNSUPPORTED,

    /** Server uses a pinned self-signed certificate; Android Credential Manager requires trusted TLS. */
    BLOCKED_SELF_SIGNED,

    /** Server URL is an IP literal or non-HTTPS; WebAuthn requires an HTTPS hostname. */
    BLOCKED_NOT_HOSTNAME,

    /** Publicly trusted HTTPS hostname: can request `WEB_AUTHENTICATION_SUPPORT_FOR_APP` if `assetlinks.json` is served. */
    ELIGIBLE_FOR_APP,

    /** Publicly trusted HTTPS hostname: can request `WEB_AUTHENTICATION_SUPPORT_FOR_BROWSER` (subject to WebView/GMS policy). */
    ELIGIBLE_FOR_BROWSER,
}

/** One validated message from the page over the `opsdeskMore` bridge. */
sealed interface DeskMoreMessage {
    data class ClipboardWrite(val text: String, val sensitive: Boolean) : DeskMoreMessage
    data class ClipboardRead(val id: String) : DeskMoreMessage
    data class ClipboardClear(val expected: String) : DeskMoreMessage
    data class WakeLock(val on: Boolean) : DeskMoreMessage
    data object Print : DeskMoreMessage
    data object PickFolder : DeskMoreMessage
    data class ShareText(val title: String, val text: String, val url: String) : DeskMoreMessage
}

/** One validated item sent into OpsDesk from Android's share sheet (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`). */
data class SharedEntry(
    val uriString: String,
    val mimeType: String,
    val displayName: String,
)

/**
 * Pure routing, validation, parsing, and policy rules for browser/desktop capabilities that the
 * Android WebView needs beyond [DeskNav], [DeskBridge], and [DeskFiles].
 *
 * Kept free of Android framework stubs so every rule is unit-tested in `DeskMoreTest`.
 */
object DeskMore {
    /** Largest `data:` URL download allowed in memory (16 MiB decoded). */
    const val MAX_DATA_BYTES = 16 * 1024 * 1024

    /** Largest incoming JSON message on `opsdeskMore`. */
    const val MAX_MESSAGE_BYTES = 256 * 1024

    /** Largest text accepted for a clipboard write or share sheet call. */
    const val MAX_CLIPBOARD_CHARS = 128 * 1024

    /** Largest number of files accepted from a single Android share sheet intent. */
    const val MAX_SHARED_FILES = 50

    /** Largest depth/count when walking a user-chosen folder for upload. */
    const val MAX_FOLDER_DEPTH = 16
    const val MAX_FOLDER_FILES = 2_000

    private val SAFE_DATA_EXT = mapOf(
        "text/plain" to "txt",
        "text/csv" to "csv",
        "text/html" to "html",
        "text/markdown" to "md",
        "application/json" to "json",
        "application/pdf" to "pdf",
        "application/zip" to "zip",
        "application/x-keepass2" to "kdbx",
        "application/octet-stream" to "bin",
        "image/png" to "png",
        "image/jpeg" to "jpg",
        "image/webp" to "webp",
        "image/gif" to "gif",
        "image/svg+xml" to "svg",
    )

    private val EXTERNAL_SCHEMES = setOf("http", "https", "mailto", "tel")
    private val IPV4 = Regex("""\d{1,3}(?:\.\d{1,3}){3}""")
    private val MESSAGE_ID = Regex("""[A-Za-z0-9._:-]{1,64}""")

    /** Behind the lock the page may only tidy up: a copied password still has to leave the clipboard in time. */
    fun whileLocked(raw: String): Boolean = when (val message = parseMessage(raw)) {
        is DeskMoreMessage.ClipboardClear -> true
        is DeskMoreMessage.WakeLock -> !message.on
        else -> false
    }

    // ------------------------------------------------------------ data: downloads

    fun isDataUrl(raw: String): Boolean = raw.trimStart().startsWith("data:", ignoreCase = true)

    /**
     * Decodes a `data:[<mime>][;base64],<payload>` URL into a safe [DataDownload].
     * Returns null for malformed URLs, payloads above [MAX_DATA_BYTES], or blocked app filenames.
     */
    fun parseDataUrl(raw: String, suggestedName: String = ""): DataDownload? {
        if (!isDataUrl(raw)) return null
        val body = raw.trimStart().substring(5)
        val comma = body.indexOf(',')
        if (comma < 0) return null
        val meta = body.substring(0, comma)
        val payload = body.substring(comma + 1)

        val parts = meta.split(';').map { it.trim() }.filter { it.isNotEmpty() }
        val isBase64 = parts.any { it.equals("base64", ignoreCase = true) }
        val mime = parts
            .firstOrNull { !it.equals("base64", ignoreCase = true) && !it.contains('=') }
            ?.lowercase(Locale.ROOT)
            ?.takeIf { '/' in it && !it.any { ch -> ch <= ' ' } }
            ?: "text/plain"

        val decoded = if (isBase64) {
            val compact = payload.filterNot { it == ' ' || it == '\t' || it == '\r' || it == '\n' }
            // Quick upper-bound check before allocating decoded bytes.
            val maxEncoded = ((MAX_DATA_BYTES.toLong() + 2L) / 3L) * 4L + 4L
            if (compact.length.toLong() > maxEncoded) return null
            try {
                Base64.getDecoder().decode(compact)
            } catch (_: IllegalArgumentException) {
                return null
            }
        } else {
            if (payload.length.toLong() > MAX_DATA_BYTES.toLong() * 3L) return null
            try {
                // Preserve literal '+' characters (data URLs are percent-encoded, not form-encoded).
                URLDecoder.decode(payload.replace("+", "%2B"), "UTF-8").toByteArray(Charsets.UTF_8)
            } catch (_: IllegalArgumentException) {
                return null
            }
        }
        if (decoded.size > MAX_DATA_BYTES) return null

        val fallback = "download.${SAFE_DATA_EXT[mime] ?: "bin"}"
        val rawName = suggestedName.trim().ifEmpty { fallback }
        val safe = DeskFiles.safeName(rawName)
        if (DeskFiles.isApp(safe)) return null
        return DataDownload(name = safe, mimeType = mime, bytes = decoded)
    }

    // ------------------------------------------------------------ same-origin new windows & terminal

    /**
     * Classifies a same-origin `target="_blank"` or `window.open` target.
     *
     * Existing [DeskNav.mainFrame] redirects `/app/terminal?host=...` straight to `/desktop/`,
     * losing the terminal query string, and drops `/api/v1/files/...` downloads opened in a new tab.
     */
    fun classifySameOriginWindow(origin: String, raw: String): SameOriginWindowAction {
        if (!DeskNav.sameOrigin(origin, raw)) return SameOriginWindowAction.REFUSE
        val path = DeskNav.pathOn(origin, raw) ?: return SameOriginWindowAction.REFUSE
        if ('\\' in path || '\u0000' in path || path.split('/').any { it == "." || it == ".." }) {
            return SameOriginWindowAction.REFUSE
        }
        return when {
            path == "/app/terminal" || path == "/desktop/app/terminal" -> SameOriginWindowAction.IN_APP_TERMINAL
            path.startsWith("/api/v1/files/") -> SameOriginWindowAction.DOWNLOAD
            path.startsWith("/i/") -> SameOriginWindowAction.EXTERNAL_BROWSER
            path == "/app" || path.startsWith("/app/") -> SameOriginWindowAction.IN_APP_DESKTOP
            DeskNav.mainFrame(origin, raw) == DeskNav.Verdict.ALLOW -> SameOriginWindowAction.IN_APP
            else -> SameOriginWindowAction.REFUSE
        }
    }

    /**
     * Rewrites `/app/terminal?host=...` (or `?s=...&guest=...`) to the packed screen URL
     * `<origin>/desktop/app/terminal?...` so the WebView opens the terminal directly instead of Home.
     */
    fun rewriteTerminalUrl(origin: String, raw: String): String? {
        if (classifySameOriginWindow(origin, raw) != SameOriginWindowAction.IN_APP_TERMINAL) return null
        val req = DeskNav.requestOn(origin, raw) ?: return null
        val query = req.substringAfter('?', "")
        val suffix = if (query.isNotEmpty()) "?$query" else ""
        return "${origin.trimEnd('/')}/desktop/app/terminal$suffix"
    }

    // ------------------------------------------------------------ external links

    /**
     * Whether a non-same-origin link may be handed to Android via `ACTION_VIEW`.
     * Only allowed after an explicit user tap (`tapped == true`).
     * Supports `http`, `https`, `mailto`, and `tel`. Always refuses `javascript:`, `file:`,
     * `content:`, `intent:`, `data:`, `blob:`, and `vbscript:`.
     */
    fun mayOpenOutside(origin: String, raw: String, tapped: Boolean): Boolean {
        if (!tapped) return false
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it <= ' ' || it == '\u007f' }) return false
        if (DeskNav.sameOrigin(origin, trimmed)) return false
        val colon = trimmed.indexOf(':')
        if (colon <= 0) return false
        val scheme = trimmed.substring(0, colon).lowercase(Locale.ROOT)
        if (scheme !in EXTERNAL_SCHEMES) return false
        return when (scheme) {
            "http", "https" -> DeskNav.outside(origin, trimmed, tapped = true)
            "mailto" -> trimmed.length > 7 && '@' in trimmed.substring(7)
            "tel" -> trimmed.substring(4).any { it.isDigit() }
            else -> false
        }
    }

    // ------------------------------------------------------------ passkeys (WebAuthn)

    /**
     * Explains whether Android WebView can enable `WebSettingsCompat.setWebAuthenticationSupport`
     * for [origin] and [pin].
     *
     * Passkeys NEVER work over a pinned self-signed certificate or an IP literal:
     * - OpsDesk's server (`opsdesk/services/passkeys.py`) rejects IP addresses.
     * - Android's Credential Manager / WebAuthn rejects TLS errors and leaf-pinned self-signed certs.
     * - `FOR_APP` additionally requires `https://<host>/.well-known/assetlinks.json` served over trusted TLS.
     */
    fun webAuthnMode(
        origin: String,
        pin: String?,
        supportedByWebView: Boolean,
        hasAssetLinks: Boolean = false,
    ): WebAuthnMode {
        if (!supportedByWebView) return WebAuthnMode.UNSUPPORTED
        if (pin != null) return WebAuthnMode.BLOCKED_SELF_SIGNED
        val host = extractHttpsHost(origin) ?: return WebAuthnMode.BLOCKED_NOT_HOSTNAME
        if (host.startsWith("[") || IPV4.matches(host) || '.' !in host) {
            return WebAuthnMode.BLOCKED_NOT_HOSTNAME
        }
        return if (hasAssetLinks) WebAuthnMode.ELIGIBLE_FOR_APP else WebAuthnMode.ELIGIBLE_FOR_BROWSER
    }

    private fun extractHttpsHost(origin: String): String? {
        val trimmed = origin.trim()
        if (!trimmed.startsWith("https://", ignoreCase = true)) return null
        val authority = trimmed.substring(8).substringBefore('/').substringBefore('?').substringBefore('#')
        if (authority.isEmpty() || '@' in authority) return null
        val host = if (authority.startsWith("[")) {
            authority.substringBefore(']') + "]"
        } else {
            authority.substringBefore(':')
        }
        return host.lowercase(Locale.ROOT).takeIf { it.isNotEmpty() }
    }

    // ------------------------------------------------------------ incoming share sheet

    /**
     * Validates a candidate incoming URI from `ACTION_SEND` / `ACTION_SEND_MULTIPLE`.
     * Accepts only `content:` URIs owned by another app (never `file://` or this app's own provider).
     */
    fun isAllowedSharedUri(uriString: String?, ownPackageName: String): Boolean {
        if (uriString.isNullOrBlank()) return false
        if (!uriString.startsWith("content://", ignoreCase = true)) return false
        val authority = uriString.substring(10).substringBefore('/').substringBefore('?').substringBefore('#')
        if (authority.isEmpty()) return false
        if (authority.equals(ownPackageName, ignoreCase = true) ||
            authority.startsWith("$ownPackageName.", ignoreCase = true)
        ) {
            return false
        }
        return true
    }

    /** Relative path normalization for folder uploads so traversal segments can never reach the server. */
    fun safeRelativeUploadPath(raw: String): String? {
        val cleaned = raw.replace('\\', '/').trim().trimStart('/')
        if (cleaned.isEmpty() || '\u0000' in cleaned) return null
        val segments = cleaned.split('/').filter { it.isNotEmpty() }
        if (segments.isEmpty() || segments.any { it == "." || it == ".." }) return null
        return segments.joinToString("/") { DeskFiles.safeName(it) }
    }

    // ------------------------------------------------------------ opsdeskMore bridge parser

    /**
     * Strictly parses a single JSON message sent to the `opsdeskMore` WebMessageListener.
     * Supports clipboard write (with optional `sensitive` flag for Android 13+), clipboard read,
     * conditional clipboard clear, wake lock toggle, print, folder picker, and native share sheet.
     */
    fun parseMessage(raw: String): DeskMoreMessage? {
        if (raw.isEmpty() || raw.toByteArray(Charsets.UTF_8).size > MAX_MESSAGE_BYTES) return null
        val fields = readFlatObject(raw) ?: return null
        val action = fields["action"] as? String ?: return null
        fun exactly(vararg names: String) = fields.keys == names.toSet() + "action"
        fun text(name: String, max: Int): String? =
            (fields[name] as? String)?.takeIf { it.length <= max }

        return when (action) {
            "clipWrite" -> {
                if (!exactly("text", "sensitive")) return null
                val content = text("text", MAX_CLIPBOARD_CHARS) ?: return null
                val sensitive = fields["sensitive"] as? Boolean ?: return null
                DeskMoreMessage.ClipboardWrite(content, sensitive)
            }
            "clipRead" -> {
                if (!exactly("id")) return null
                val id = text("id", 64)?.takeIf { MESSAGE_ID.matches(it) } ?: return null
                DeskMoreMessage.ClipboardRead(id)
            }
            "clipClear" -> {
                if (exactly()) DeskMoreMessage.ClipboardClear("")
                else if (exactly("expected")) text("expected", MAX_CLIPBOARD_CHARS)?.let(DeskMoreMessage::ClipboardClear)
                else null
            }
            "wakeLock" -> {
                if (!exactly("on")) return null
                val on = fields["on"] as? Boolean ?: return null
                DeskMoreMessage.WakeLock(on)
            }
            "print" -> if (exactly()) DeskMoreMessage.Print else null
            "pickFolder" -> if (exactly()) DeskMoreMessage.PickFolder else null
            "share" -> {
                if (!exactly("title", "text", "url")) return null
                val title = text("title", 200) ?: return null
                val body = text("text", MAX_CLIPBOARD_CHARS) ?: return null
                val url = text("url", 2048) ?: return null
                if (url.isNotEmpty() && !url.startsWith("https://", ignoreCase = true) && !url.startsWith("http://", ignoreCase = true)) {
                    return null
                }
                DeskMoreMessage.ShareText(title, body, url)
            }
            else -> null
        }
    }

    /** Flat JSON parser allowing only string and boolean values; rejects duplicate keys and trailing text. */
    private fun readFlatObject(raw: String): Map<String, Any>? {
        var at = 0
        val out = mutableMapOf<String, Any>()
        fun space() {
            while (at < raw.length && raw[at] in " \t\r\n") at++
        }
        fun next(c: Char): Boolean {
            space()
            if (raw.getOrNull(at) != c) return false
            at++
            return true
        }
        fun readString(): String? {
            if (raw.getOrNull(at) != '"') return null
            at++
            val sb = StringBuilder()
            while (true) {
                val c = raw.getOrNull(at++) ?: return null
                when {
                    c == '"' -> return sb.toString()
                    c < ' ' -> return null
                    c != '\\' -> sb.append(c)
                    else -> {
                        val esc = when (val e = raw.getOrNull(at++)) {
                            '"', '\\', '/' -> e
                            'b' -> '\b'
                            'f' -> '\u000c'
                            'n' -> '\n'
                            'r' -> '\r'
                            't' -> '\t'
                            'u' -> {
                                val hex = raw.substring(at, (at + 4).coerceAtMost(raw.length))
                                if (hex.length != 4) return null
                                at += 4
                                hex.toIntOrNull(16)?.toChar() ?: return null
                            }
                            else -> return null
                        }
                        sb.append(esc)
                    }
                }
            }
        }
        fun readValue(): Any? {
            space()
            return when {
                raw.startsWith("true", at) -> true.also { at += 4 }
                raw.startsWith("false", at) -> false.also { at += 5 }
                else -> readString()
            }
        }
        if (!next('{')) return null
        if (!next('}')) {
            do {
                space()
                val key = readString() ?: return null
                if (key in out || !next(':')) return null
                out[key] = readValue() ?: return null
            } while (next(','))
            if (!next('}')) return null
        }
        space()
        return out.takeIf { at == raw.length }
    }
}
