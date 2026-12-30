package uk.devops.opsdesk

import com.wireguard.crypto.KeyPair
import java.io.IOException
import java.net.URI
import java.net.URISyntaxException
import java.net.URLDecoder
import java.net.URLEncoder
import javax.net.ssl.SSLException
import org.json.JSONObject

/**
 * The links of an invitation, read as on Ubuntu (desktop/internal/desk/invitation). The page of an invitation opens this app with
 * opsdesk://join?server=vpn.example.com&name=anna. Any app can make such a link and others can see it, so it never has a password and only
 * fills in what a person could type. The one-time link itself, https://vpn.example.com:8090/i/<token>#cert=<sha256>, can be scanned as a QR code or pasted:
 * it is all that this phone needs, and whoever has it can use it up.
 */
object Invitation {
    /** [cert] is the server's own certificate, as the link says it: whoever shows the code knows that server. */
    data class Link(val origin: String, val token: String, val cert: String? = null)

    /** What the server says about a link that still works. One of the two is set. [pin] is the certificate that it has to have from now on. */
    data class Found(val person: String = "", val device: String = "", val pin: String? = null)

    /** What the link gave: the password of a person, or the WireGuard settings of a device. No data class: it must not get into a text by accident. */
    class Opened(val person: String = "", val password: String = "", val device: String = "", val settings: String = "")

    private const val SCHEME = "opsdesk"
    private const val WRONG = "This invitation link is not valid. Type the server and the name from the page of your invitation."
    private const val CUT = "This invitation link is not complete. Copy the whole link again."
    private const val NONE = "The server does not know this invitation. Copy the whole link again, or ask for a new one."
    private const val MANY = "Too many tries. Try again in ten minutes."
    private const val OTHER = "The server gave an answer that this app does not know."
    private const val SILENT = "The server did not answer. Check your internet connection and try again."
    private const val UNSURE = "The server did not answer in time. The link may be used up now: if it does not work again, ask for a new one."
    private const val POSING = "The server that answers is not the one that made this invitation. Someone may be posing as it, so nothing was sent. Ask for a new invitation."
    private const val UNNAMED = "This link does not say which server it is for, and nobody vouches for the one that answers, so nothing was sent. " +
        "Update the server, and ask for a new invitation."
    private const val UNSAFE = "A secure connection to the server could not be made."

    private val PERSON = Regex("[a-z0-9][a-z0-9._-]{0,31}") // as the server has them (internal/people)
    private val PLACE = Regex("(https://)?[^/?#@\\s]+/?", RegexOption.IGNORE_CASE)
    private val TOKEN = Regex("[A-Za-z0-9_-]{43}") // 32 bytes (internal/auth)
    private val CERT = Regex("cert=([0-9A-Fa-f]{64})")
    private val FOR_WHOM = Regex(", as <strong>([a-z0-9][a-z0-9._-]{0,31})</strong>") // only names that a server can give: no other text gets into the question
    private val FOR_WHAT = Regex("This link gives <strong>([A-Za-z0-9][A-Za-z0-9._-]{0,31})</strong> access")
    private val ENDED = Regex("This link has (already been used|expired|been revoked)\\.")
    private val CSRF = Regex("name=\"csrf\" value=\"([^\"<>]{8,200})\"")
    private val PASSWORD = Regex("<dt>Password</dt><dd>([^<]{4,100})</dd>")
    private val NUMBERED = Regex("&#(\\d{1,5});")

    /** Whether the text is meant to be the link that opens the app. */
    fun isJoin(text: String): Boolean = ':' in text && text.trim().substringBefore(':').equals(SCHEME, ignoreCase = true)

    /**
     * The one-time link that the page of an invitation hands to this app, opsdesk://invite?link=…, or null. The page names this app in it, so on its way no
     * other app sees it. But any app can send one here: the person is asked before it is used.
     */
    fun handed(text: String): String? = try {
        URI(text.trim()).takeIf { it.scheme.equals(SCHEME, ignoreCase = true) && it.host == "invite" }?.rawQuery?.takeIf { it.startsWith("link=") && '&' !in it }
            ?.let { URLDecoder.decode(it.removePrefix("link="), "UTF-8") }
    } catch (_: URISyntaxException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    }

    /** The server, as the first page takes it, and the name of the person. */
    fun join(link: String): Pair<String, String> {
        val text = link.trim()
        if (text.length > 500 || !isJoin(text)) throw ApiError(WRONG)
        val uri = try {
            URI(text)
        } catch (_: URISyntaxException) {
            throw ApiError(WRONG)
        }
        if (uri.host != "join" || uri.rawUserInfo != null || uri.port != -1 || uri.rawPath !in listOf("", "/") || uri.rawFragment != null) throw ApiError(WRONG)
        val said = try {
            uri.rawQuery.orEmpty().split('&').map { it.substringBefore('=') to URLDecoder.decode(it.substringAfter('=', ""), "UTF-8") }
        } catch (_: IllegalArgumentException) {
            throw ApiError(WRONG)
        }
        val server = said.singleOrNull { it.first == "server" }?.second.orEmpty()
        val name = said.singleOrNull { it.first == "name" }?.second.orEmpty()
        if (said.size != 2 || !PERSON.matches(name) || !PLACE.matches(server)) throw ApiError(WRONG)
        // With https:// a server without a port is looked for at both of the ports it can have.
        val address = Address.normalize(if ("://" in server) server else "https://$server") ?: throw ApiError(WRONG)
        return address to name
    }

    /** The one-time link in what was pasted or scanned, or null when it is something else. A mail can break it into lines. */
    fun read(text: String): Link? {
        val uri = try {
            URI(text.filterNot(Char::isWhitespace))
        } catch (_: URISyntaxException) {
            return null
        }
        val path = uri.rawPath.orEmpty()
        if (!uri.scheme.equals("https", ignoreCase = true) || !path.startsWith("/i/")) return null
        if (uri.rawUserInfo != null || uri.rawQuery != null) throw ApiError(WRONG)
        val origin = Address.normalize("https://${uri.rawAuthority}") ?: throw ApiError(WRONG)
        val token = path.removePrefix("/i/").removeSuffix("/")
        if (!TOKEN.matches(token)) throw ApiError(CUT)
        val cert = uri.rawFragment?.let(CERT::matchEntire)?.groupValues?.get(1)?.uppercase()?.chunked(2)?.joinToString(":")
        return Link(origin, token, cert)
    }

    /**
     * Asks the server about the link, which does not use it up. The link is only sent to a server that has the certificate which it names, also when
     * Android trusts another one, and to one that Android trusts when it names none. Nobody is asked about another: they could not know. Blocks.
     */
    fun look(link: Link): Found = try {
        Visit(link, link.cert).look().second.copy(pin = link.cert)
    } catch (_: UntrustedCertificate) {
        throw ApiError(if (link.cert != null) POSING else UNNAMED)
    }

    /**
     * Uses the link up for this phone, and is its device: no name, no password. Null when the server is older than this and knows only [open].
     * Blocks. [machine] is always the same for this phone, as in [Person.signIn].
     */
    fun enter(link: Link, found: Found, device: String, machine: String): SignedIn? {
        val own = KeyPair() // made here, and only its public half is sent
        val asked = JSONObject().put("token", link.token).put("device", device).put("machine", Person.machineOf(found.person, machine))
            .put("key", own.publicKey.toBase64())
        val got = try {
            Api(link.origin, found.pin).post("/api/v1/people/join", asked, once = true)
        } catch (_: SignedOut) {
            return null
        } catch (e: ApiError) {
            if (e.code in OLDER) return null // a link that is not known is told by [open] too
            throw e
        }
        return SignedIn(Server(link.origin, found.pin), found.person.ifEmpty { null }, got.optString("device"), Person.withKey(got.optString("config"), own))
    }

    private val OLDER = setOf("not_found", "bad_request")

    /** The same on an older server, as in a browser, which gives a person a new password. After it the link is worth nothing, so the caller has to keep what it gives. Blocks. */
    fun open(link: Link, pin: String?): Opened {
        val visit = Visit(link, pin)
        val (page, found) = visit.look()
        val csrf = CSRF.find(page)?.let { plain(it.groupValues[1]) } ?: throw ApiError(OTHER)
        val answer = visit.send("POST", "/open", "csrf=" + URLEncoder.encode(csrf, "UTF-8"))
        ended(answer)
        if (found.person.isEmpty()) return Opened(device = found.device, settings = visit.send("GET", "/download"))
        val password = PASSWORD.find(answer) ?: throw ApiError(OTHER)
        return Opened(person = found.person, password = plain(password.groupValues[1]))
    }

    private fun ended(page: String) {
        ENDED.find(page)?.let { throw ApiError("This invitation has ${it.groupValues[1]}. Ask for a new one.") }
    }

    /** What Go's templates write for a sign that means something in HTML. */
    private fun plain(html: String): String = html.replace(NUMBERED) { it.groupValues[1].toInt().toChar().toString() }
        .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")

    /** The page of one link, as a browser goes through it: with the cookies that it was given. */
    private class Visit(private val link: Link, private val pin: String?) {
        private val cookies = mutableMapOf<String, String>()

        fun look(): Pair<String, Found> {
            val page = send("GET", "")
            ended(page)
            FOR_WHOM.find(page)?.let { return page to Found(person = plain(it.groupValues[1])) }
            FOR_WHAT.find(page)?.let { return page to Found(device = plain(it.groupValues[1])) }
            throw ApiError(OTHER)
        }

        fun send(method: String, path: String, form: String? = null): String {
            val conn = Tls.open("${link.origin}/i/${link.token}$path", pin)
            try {
                conn.requestMethod = method
                if (cookies.isNotEmpty()) conn.setRequestProperty("Cookie", cookies.entries.joinToString("; ") { "${it.key}=${it.value}" })
                if (form != null) {
                    val body = form.toByteArray()
                    conn.doOutput = true
                    conn.setFixedLengthStreamingMode(body.size) // so that it is never sent a second time by itself
                    conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                    conn.setRequestProperty("Origin", link.origin)
                    conn.outputStream.use { it.write(body) }
                }
                when (conn.responseCode) {
                    200 -> Unit
                    404 -> throw ApiError(NONE)
                    429 -> throw ApiError(MANY)
                    else -> throw ApiError(OTHER)
                }
                for ((header, lines) in conn.headerFields) {
                    if (!"Set-Cookie".equals(header, ignoreCase = true)) continue
                    for (line in lines) cookies[line.substringBefore('=').trim()] = line.substringBefore(';').substringAfter('=', "")
                }
                return conn.inputStream.use(Api::text)
            } catch (_: SSLException) {
                val seen = Tls.look(link.origin)
                if (seen != null && seen != pin) throw UntrustedCertificate(seen)
                throw ApiError(UNSAFE)
            } catch (_: IOException) { // what it says has the link in it
                throw ApiError(if (method == "GET" && path.isEmpty()) SILENT else UNSURE)
            } finally {
                conn.disconnect()
            }
        }
    }
}
