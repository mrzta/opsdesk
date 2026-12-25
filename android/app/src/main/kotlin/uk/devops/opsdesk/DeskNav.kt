package uk.devops.opsdesk

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate

/** Where the page may go: the rules of desktop/internal/desk/nav/nav.go. */
object DeskNav {
    enum class Verdict {
        ALLOW,

        /** A page of the web interface: the app's own screens open instead. */
        DESKTOP,
        REFUSE,
    }

    private class Place(val scheme: String, val host: String, val port: Int, val rawPath: String, val path: String) {
        fun sameOrigin(other: Place) = scheme == other.scheme && host == other.host && port == other.port
    }

    private val ADDRESS = Regex("""([A-Za-z][A-Za-z0-9+.-]*)://([^/?#\\]*)([^?#]*).*""")
    private val HOST = Regex("""(\[[0-9A-Fa-f:.]+\]|[^:\[\]@%]+)(?::(\d{1,5}))?""")

    /** Null for anything that is not a plain address: no host, a user name in it, or not readable. */
    private fun parse(raw: String): Place? {
        if (raw.any { it <= ' ' || it == '\u007f' }) return null
        val (scheme, authority, rawPath) = ADDRESS.matchEntire(raw)?.destructured ?: return null
        val (host, given) = HOST.matchEntire(authority)?.destructured ?: return null
        val name = scheme.lowercase()
        val port = given.toIntOrNull() ?: when (name) {
            "https" -> 443
            "http" -> 80
            else -> 0
        }
        if (given.isNotEmpty() && port !in 1..65535) return null
        return Place(name, host.lowercase(), port, rawPath, decode(rawPath) ?: return null)
    }

    private fun decode(path: String): String? {
        if ('%' !in path) return path
        val out = ByteArrayOutputStream()
        var i = 0
        while (i < path.length) {
            if (path[i] == '%') {
                val high = path.getOrNull(i + 1)?.digitToIntOrNull(16) ?: return null
                val low = path.getOrNull(i + 2)?.digitToIntOrNull(16) ?: return null
                out.write(high * 16 + low)
                i += 3
            } else {
                val next = path.offsetByCodePoints(i, 1)
                out.write(path.substring(i, next).toByteArray())
                i = next
            }
        }
        return try {
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(out.toByteArray())).toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    /** Exactly the same https scheme, host and port as [origin]. */
    fun sameOrigin(origin: String, raw: String): Boolean {
        val server = parse(origin) ?: return false
        return server.scheme == "https" && parse(raw)?.sameOrigin(server) == true
    }

    /** The decoded path, or null when [raw] is not on the server. */
    fun pathOn(origin: String, raw: String): String? = if (sameOrigin(origin, raw)) parse(raw)?.path else null

    /**
     * What the screens and the sign-in pages ask the server for; [path] is decoded. The WebView asks for more by itself,
     * such as /favicon.ico. To someone not signed in the server answers all else with its sign-in page and a new session
     * cookie, and then the sign-in that is open here no longer counts.
     */
    fun forServer(path: String): Boolean = !dots(path) && '\\' !in path && (
        path.startsWith("/api/") || path == "/login" || path.startsWith("/login/") ||
            path == "/logout" || path == "/setup" || path.startsWith("/static/") || path == "/manifest.webmanifest"
        )

    /** Path and query as they are sent to the server, or null when [raw] is not on it. */
    fun requestOn(origin: String, raw: String): String? {
        if (!sameOrigin(origin, raw)) return null
        val rest = raw.substringBefore('#').substringAfter("://")
        val path = rest.indexOf('/')
        return if (path < 0) null else rest.substring(path)
    }

    private fun dots(path: String) = path.split('/').any { it == "." || it == ".." }

    fun mainFrame(origin: String, raw: String): Verdict {
        val at = parse(raw) ?: return Verdict.REFUSE
        val server = parse(origin) ?: return Verdict.REFUSE
        if (server.scheme != "https" || !at.sameOrigin(server)) return Verdict.REFUSE
        val sent = at.rawPath.lowercase()
        if ('\\' in sent || "%2f" in sent || "%5c" in sent || '\u0000' in at.path || dots(at.path)) return Verdict.REFUSE
        val path = at.path
        return when {
            path == "/app" || path.startsWith("/app/") -> Verdict.DESKTOP
            path.startsWith("/desktop/") -> Verdict.ALLOW
            path == "/login" || path.startsWith("/login/") || path.startsWith("/static/") -> Verdict.ALLOW
            path == "/manifest.webmanifest" || path == "/setup" -> Verdict.ALLOW
            else -> Verdict.REFUSE
        }
    }

    /** A web link that opens in the phone's browser: only after the person's own tap. */
    fun outside(origin: String, raw: String, tapped: Boolean): Boolean {
        if (!tapped || sameOrigin(origin, raw)) return false
        val at = parse(raw) ?: return false
        return at.scheme == "http" || at.scheme == "https"
    }

    /** Only the app's own screens may talk to the app; not the sign-in page of an older server. */
    fun mayTalk(origin: String, source: String): Boolean {
        val path = pathOn(origin, source) ?: return false
        return path.startsWith("/desktop/") && !dots(path) && '\\' !in path && '\u0000' !in path
    }

    /** Whether to go on although Android does not trust the certificate: only for the accepted one, on this server. */
    fun accepts(origin: String, url: String, pin: String?, leaf: X509Certificate?): Boolean {
        if (pin == null || leaf == null || !sameOrigin(origin, url) || Tls.fingerprint(leaf) != pin) return false
        return try {
            leaf.checkValidity()
            true
        } catch (_: CertificateException) {
            false
        }
    }
}

/** The packed screens under /desktop/: the rules of desktop/internal/desk/page/page.go. */
object DeskFilesServed {
    const val CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
        "font-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; object-src 'none'; frame-src 'none'; " +
        "frame-ancestors 'none'; form-action 'self'"

    class Answer(val status: Int, val reason: String, val mime: String, val charset: String?, val body: ByteArray) {
        /** Without Content-Type: the WebView makes that from [mime] and [charset]. */
        val headers: Map<String, String> = buildMap {
            put("Cache-Control", "no-store")
            put("X-Content-Type-Options", "nosniff")
            put("Content-Security-Policy", CSP)
            if (status == 405) put("Allow", "GET, HEAD")
        }
    }

    private const val UTF8 = "utf-8"
    private val TEXT = mapOf(
        "html" to "text/html",
        "js" to "text/javascript",
        "mjs" to "text/javascript",
        "css" to "text/css",
        "json" to "application/json",
        "map" to "application/json",
        "txt" to "text/plain",
    )
    private val BINARY = mapOf(
        "svg" to "image/svg+xml",
        "png" to "image/png",
        "ico" to "image/x-icon",
        "webmanifest" to "application/manifest+json",
        "woff2" to "font/woff2",
        "woff" to "font/woff",
        "ttf" to "font/ttf",
        "wasm" to "application/wasm",
    )

    private fun plain(status: Int, reason: String, text: String) =
        Answer(status, reason, "text/plain", UTF8, "$text\n".toByteArray())

    fun notFound() = plain(404, "Not Found", "Not found")

    fun refused() = plain(403, "Forbidden", "Not allowed")

    /** [path] is decoded; [read] gives a packed file, or null when there is none. */
    fun resolve(method: String, path: String, read: (String) -> ByteArray?): Answer {
        if (method != "GET" && method != "HEAD") return plain(405, "Method Not Allowed", "Method not allowed")
        if (!path.startsWith("/desktop/")) return notFound()
        var file = path.removePrefix("/desktop/")
        if (file.isEmpty() || file == "app" || file.startsWith("app/")) file = "index.html" // the page itself reads the address
        if (file.any { it == '\u0000' || it == '\r' || it == '\n' || it == '\\' }) return notFound()
        if (file.split('/').any { it.isEmpty() || it.startsWith(".") }) return notFound()
        val body = read(file) ?: return notFound()
        val kind = file.substringAfterLast('/').substringAfterLast('.', "").lowercase()
        val text = TEXT[kind]
        return Answer(
            200,
            "OK",
            text ?: BINARY[kind] ?: "application/octet-stream",
            if (text != null) UTF8 else null,
            if (method == "HEAD") ByteArray(0) else body,
        )
    }
}
