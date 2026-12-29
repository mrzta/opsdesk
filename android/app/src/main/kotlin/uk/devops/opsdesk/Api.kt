package uk.devops.opsdesk

import java.io.IOException
import java.io.InputStream
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import org.json.JSONException
import org.json.JSONObject

/** Something to tell the user, in words made for them. */
open class ApiError(message: String, val code: String = "") : Exception(message)

/** The server does not take this without a sign-in. */
class SignedOut : ApiError("The server does not accept this without a sign-in.")

/** Android does not trust the certificate, or it is no longer the known one. */
class UntrustedCertificate(val sha256: String) : ApiError("The server's certificate is not trusted.")

/** What an exit node is read and chosen with: see [DeviceApi]. Calls block. */
interface ExitApi {
    /** This phone's WireGuard settings, with their private key. */
    fun settings(client: String): String

    fun read(op: String): JSONObject

    fun change(op: String, input: JSONObject): JSONObject
}

/** One OpsDesk server, asked by a stranger. [pin] is its certificate when Android itself does not trust that. Calls block. */
class Api(val base: String, val pin: String?) {
    private class Answer(val status: Int, val body: String, val retry: String?)

    /** Throws when there is no OpsDesk server. Nothing about anybody is sent. */
    fun start() {
        if (!json(send("GET", "/login")).has("csrf")) throw notOpsDesk()
    }

    fun get(path: String): JSONObject = result(send("GET", path))

    fun post(path: String, input: JSONObject): JSONObject = result(send("POST", path, input.toString()))

    private fun result(a: Answer): JSONObject {
        if (a.status == 401) throw SignedOut()
        val page = json(a)
        if (page.optBoolean("ok")) return page.optJSONObject("result") ?: throw notOpsDesk()
        val error = page.optJSONObject("error")
        val said = error?.optString("message")?.takeIf { it.isNotBlank() }
            ?: a.retry?.let { "The server is busy. Try again in $it seconds." }
            ?: "The server answered with an error (${a.status})."
        throw ApiError(said, error?.optString("code").orEmpty())
    }

    private fun json(a: Answer): JSONObject = try {
        JSONObject(a.body)
    } catch (_: JSONException) {
        throw if (a.status >= 500) ApiError("The server answered with an error (${a.status}).") else notOpsDesk()
    }

    private fun notOpsDesk() = ApiError("There is no OpsDesk server at $base.")

    private fun send(method: String, path: String, body: String? = null): Answer {
        val conn = URL(base + path).openConnection() as HttpsURLConnection
        try {
            if (pin != null) {
                conn.sslSocketFactory = Tls.pinnedFactory(pin)
                // The one certificate is the proof, also when it names another address.
                conn.setHostnameVerifier { _, session ->
                    Tls.fingerprint(session.peerCertificates[0] as java.security.cert.X509Certificate) == pin
                }
            }
            conn.requestMethod = method
            conn.instanceFollowRedirects = false // what is sent goes to this address only
            conn.useCaches = false
            conn.connectTimeout = TIMEOUT_MS
            conn.readTimeout = TIMEOUT_MS
            conn.setRequestProperty("Accept", "application/json")
            conn.setRequestProperty("User-Agent", "OpsDesk VPN for Android")
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toByteArray()) }
            }
            val status = conn.responseCode
            val location = conn.getHeaderField("Location")
            if (status in 300..399 && location != null) {
                Address.movedTo(base, location)?.let { throw ApiError("This server's address is $it. Type that one.") }
            }
            val stream = if (status >= 400) conn.errorStream else conn.inputStream
            return Answer(status, stream?.use(::text).orEmpty(), conn.getHeaderField("Retry-After"))
        } catch (_: SSLException) {
            val seen = Tls.look(base)
            if (seen != null && seen != pin) throw UntrustedCertificate(seen)
            throw ApiError("A secure connection to the server could not be made.")
        } catch (_: IOException) {
            throw ApiError(UNREACHABLE)
        } finally {
            conn.disconnect()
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
        private const val MAX_BYTES = 1024 * 1024
        const val UNREACHABLE = "The server can't be reached. Check that this phone is on its network or VPN."

        /** The first of these addresses where an OpsDesk server answers, with whatever certificate: who it is shows the sign-in. */
        fun find(addresses: List<String>): Api {
            var last: ApiError? = null
            for (address in addresses) {
                try {
                    return try {
                        Api(address, null).apply { start() }
                    } catch (e: UntrustedCertificate) {
                        Api(address, e.sha256).apply { start() }
                    }
                } catch (e: ApiError) {
                    last = if (e.message == UNREACHABLE) ApiError(closed(address)) else e
                }
            }
            throw last ?: ApiError(UNREACHABLE)
        }

        /** For an address that was just typed. */
        private fun closed(address: String): String {
            val port = address.substringAfterLast(':').toIntOrNull() ?: 443
            return "The server did not answer at this address. Is it right? A new server also needs TCP port $port open, on your hosting company's website, under Firewall."
        }
    }
}
