package uk.devops.opsdesk

import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import org.json.JSONException
import org.json.JSONObject

/** Something to tell the user, in words made for them. */
open class ApiError(message: String, val code: String = "") : Exception(message)

/** The sign-in has ended (12 hours without use, a changed password, or signed out elsewhere). */
class SignedOut : ApiError("Your sign-in has ended. Sign in again.")

/** The certificate is not trusted yet, or is no longer the accepted one. */
class UntrustedCertificate(val sha256: String, val changed: Boolean) :
    ApiError("The server's certificate is not trusted.")

/** The server answers under another address. */
class Moved(val address: String) : ApiError("This server's address is $address. Continue there.")

enum class Next { SIGN_IN, CODE, DONE }

/**
 * One OpsDesk server, spoken to like its web interface does: a session cookie, and a CSRF token on
 * every change. Calls block.
 */
open class Api(val base: String, private val pin: String?, cookie: String? = null) {
    @Volatile var cookie: String? = cookie
        private set
    @Volatile private var csrf = ""

    /** The screens share this session, and the server renews its cookie there: the newest one counts. */
    fun renewed(newest: String?) {
        if (newest != null) cookie = newest
    }

    private class Answer(val status: Int, val location: String?, val body: String, val retry: String?)

    // ------------------------------------------------------------ signing in

    /** Finds the server. No password is asked for or sent before this has worked. */
    fun start(): Next {
        val a = send("GET", "/login")
        if (a.status in 300..399) return Next.DONE.also { session() } // a server without sign-in
        val page = json(a)
        if (!page.has("csrf")) throw notOpsDesk()
        csrf = page.getString("csrf")
        return Next.SIGN_IN
    }

    fun signIn(user: String, password: String): Next = form("/login", "username" to user, "password" to password)

    fun code(code: String): Next = form("/login/2fa", "code" to code.trim())

    private fun form(path: String, vararg values: Pair<String, String>): Next {
        val body = (values.toList() + ("csrf" to csrf)).joinToString("&") { (k, v) ->
            k + "=" + URLEncoder.encode(v, "UTF-8")
        }
        val a = send("POST", path, body, "application/x-www-form-urlencoded")
        val page = json(a)
        page.optString("csrf").takeIf { it.isNotEmpty() }?.let { csrf = it }
        if (!page.optBoolean("ok")) throw ApiError(message(page, a))
        return when (page.optString("next").substringBefore('?')) {
            "/login" -> { // the code came too late: the password is asked for again
                start()
                Next.SIGN_IN
            }
            "/login/2fa" -> {
                csrf = json(send("GET", "/login/2fa")).getString("csrf")
                Next.CODE
            }
            else -> {
                session()
                Next.DONE
            }
        }
    }

    /** Checks the sign-in and gets the token that changes need. */
    fun session() {
        csrf = result(send("GET", "/api/v1/session")).getString("csrf")
    }

    fun signOut() {
        if (csrf.isEmpty()) session()
        send("POST", "/logout", "", "application/x-www-form-urlencoded")
        cookie = null
    }

    // ------------------------------------------------------------ operations

    fun devices(): List<Device> = Parse.devices(read("clients.list?with_spark=false"))

    /** [expiry] is only for a device whose time ran out: "30d" or "never". */
    fun switch(client: String, on: Boolean, expiry: String? = null) {
        if (csrf.isEmpty()) session()
        val input = JSONObject().put("name", client)
        if (on && expiry != null) input.put("expiry", expiry)
        val op = if (on) "clients.enable" else "clients.disable"
        result(send("POST", "/api/v1/ops/$op", input.toString(), "application/json"))
    }

    /** Makes a new VPN device. [allTraffic]: everything goes through the VPN, or only the home network. */
    fun add(client: String, allTraffic: Boolean) {
        if (csrf.isEmpty()) session()
        val input = JSONObject().put("name", client).put("profile", if (allTraffic) "full" else "split")
        result(send("POST", "/api/v1/ops/clients.add", input.toString(), "application/json"))
    }

    /** A device's WireGuard settings, with its private key. */
    open fun settings(client: String): String =
        read("clients.get_config?name=" + URLEncoder.encode(client, "UTF-8")).getString("config")

    /** Runs one server operation that changes something and returns its result. See docs/CORE.md. */
    open fun change(op: String, input: JSONObject): JSONObject {
        if (csrf.isEmpty()) session()
        return result(send("POST", "/api/v1/ops/$op", input.toString(), "application/json"))
    }

    /** Reads one operation; [op] may carry a query string. */
    open fun read(op: String): JSONObject = result(send("GET", "/api/v1/ops/$op"))

    /**
     * Gets a file; [form] is the body of a download the page started with a form. [save] gets the name the
     * server gives it, or null, and its content. Nothing is kept in memory.
     */
    fun download(path: String, form: String?, save: (String?, InputStream) -> Unit) {
        val conn = open(if (form == null) "GET" else "POST", path)
        try {
            conn.readTimeout = DOWNLOAD_TIMEOUT_MS
            if (form != null) write(conn, form, "application/x-www-form-urlencoded")
            val status = conn.responseCode
            if (status == 401) throw SignedOut()
            if (status != 200) {
                val said = conn.errorStream?.use(::text).orEmpty()
                val page = try {
                    JSONObject(said)
                } catch (_: JSONException) {
                    JSONObject()
                }
                throw ApiError(message(page, Answer(status, null, said, null)))
            }
            conn.inputStream.use { save(fileName(conn.getHeaderField("Content-Disposition")), it) }
        } catch (_: IOException) {
            throw ApiError("The download did not finish. Try again.")
        } finally {
            conn.disconnect()
        }
    }

    // ------------------------------------------------------------ HTTP

    private fun result(a: Answer): JSONObject {
        if (a.status == 401) throw SignedOut()
        val page = json(a)
        if (!page.optBoolean("ok")) {
            throw ApiError(message(page, a), page.optJSONObject("error")?.optString("code").orEmpty())
        }
        return page.optJSONObject("result") ?: throw notOpsDesk()
    }

    private fun message(page: JSONObject, a: Answer): String =
        page.optJSONObject("error")?.optString("message")?.takeIf { it.isNotBlank() }
            ?: page.optString("error").takeIf { it.isNotBlank() }
            ?: a.retry?.let { "The server is busy. Try again in $it seconds." }
            ?: "The server answered with an error (${a.status})."

    private fun json(a: Answer): JSONObject = try {
        JSONObject(a.body)
    } catch (_: JSONException) {
        throw if (a.status >= 500) ApiError("The server answered with an error (${a.status}).") else notOpsDesk()
    }

    private fun notOpsDesk() = ApiError("There is no OpsDesk server at $base.")

    /** Ready to send; nothing has gone out yet. */
    private fun open(method: String, path: String): HttpsURLConnection {
        val conn = URL(base + path).openConnection() as HttpsURLConnection
        if (pin != null) {
            conn.sslSocketFactory = Tls.pinnedFactory(pin)
            // The one accepted certificate is the proof, also when it names another address.
            conn.setHostnameVerifier { _, session ->
                Tls.fingerprint(session.peerCertificates[0] as java.security.cert.X509Certificate) == pin
            }
        }
        conn.requestMethod = method
        conn.instanceFollowRedirects = false // the cookie and password go to this address only
        conn.useCaches = false
        conn.connectTimeout = TIMEOUT_MS
        conn.readTimeout = TIMEOUT_MS
        conn.setRequestProperty("Accept", "application/json")
        conn.setRequestProperty("User-Agent", "OpsDesk VPN for Android")
        cookie?.let { conn.setRequestProperty("Cookie", "$COOKIE=$it") }
        return conn
    }

    private fun write(conn: HttpsURLConnection, body: String, type: String?) {
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", type)
        conn.outputStream.use { it.write(body.toByteArray()) }
    }

    private fun send(method: String, path: String, body: String? = null, type: String? = null): Answer {
        val conn = open(method, path)
        try {
            if (path.startsWith("/api/") && method != "GET") conn.setRequestProperty("X-CSRF-Token", csrf)
            if (path == "/logout") conn.setRequestProperty("X-CSRF-Token", csrf)
            if (body != null) write(conn, body, type)
            val status = conn.responseCode
            keepCookie(conn)
            val location = conn.getHeaderField("Location")
            if (status in 300..399 && location != null) {
                Address.movedTo(base, location)?.let { throw Moved(it) }
            }
            val stream = if (status >= 400) conn.errorStream else conn.inputStream
            return Answer(status, location, stream?.use(::text).orEmpty(), conn.getHeaderField("Retry-After"))
        } catch (e: SSLException) {
            val seen = Tls.look(base)
            if (seen != null && seen != pin) throw UntrustedCertificate(seen, changed = pin != null)
            throw ApiError("A secure connection to the server could not be made.")
        } catch (e: SocketTimeoutException) {
            throw ApiError(UNREACHABLE)
        } catch (e: IOException) {
            throw ApiError(UNREACHABLE)
        } finally {
            conn.disconnect()
        }
    }

    private fun keepCookie(conn: HttpURLConnection) {
        conn.headerFields.filterKeys { it.equals("Set-Cookie", ignoreCase = true) }.values.flatten().forEach {
            val (name, value) = it.substringBefore(';').split('=', limit = 2).takeIf { p -> p.size == 2 }
                ?: return@forEach
            if (name.trim() == COOKIE) cookie = value.trim().ifEmpty { null }
        }
    }

    private fun text(stream: InputStream): String {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val n = stream.read(buffer)
            if (n < 0) return out.toString("UTF-8")
            out.write(buffer, 0, n)
            if (out.size() > MAX_BYTES) throw ApiError("The server's answer is too large.")
        }
    }

    companion object {
        const val TIMEOUT_MS = 15_000
        private const val DOWNLOAD_TIMEOUT_MS = 60_000 // a zip is made while it is sent
        private const val MAX_BYTES = 8 * 1024 * 1024
        const val COOKIE = "opsdeskvpn"
        const val UNREACHABLE = "The server can't be reached. Check that this phone is on its network or VPN."

        /** For an address that was just typed. */
        fun closed(address: String): String {
            val port = address.substringAfterLast(':').toIntOrNull() ?: 443
            return "The server can't be reached. Check the number. Then let TCP port $port in, on your hosting company's website, under Firewall."
        }

        /** The first of these where an OpsDesk server answers, with whatever certificate: the person is asked about that later. */
        fun first(addresses: List<String>): String = addresses.firstOrNull { address ->
            try {
                try {
                    Api(address, null).start()
                } catch (e: UntrustedCertificate) {
                    Api(address, e.sha256).start()
                }
                true
            } catch (_: ApiError) {
                false
            }
        } ?: addresses.last()

        /** The name in a Content-Disposition header, or null. */
        fun fileName(header: String?): String? {
            if (header == null) return null
            val coded = Regex("""filename\*=UTF-8''([^;]+)""", RegexOption.IGNORE_CASE).find(header)?.groupValues?.get(1)
            if (coded != null) {
                try {
                    return URLDecoder.decode(coded.trim().replace("+", "%2B"), "UTF-8")
                } catch (_: IllegalArgumentException) {
                    // Not readable: the plain name follows.
                }
            }
            return Regex("""filename="?([^";]+)""", RegexOption.IGNORE_CASE).find(header)?.groupValues?.get(1)?.trim()
        }
    }
}
