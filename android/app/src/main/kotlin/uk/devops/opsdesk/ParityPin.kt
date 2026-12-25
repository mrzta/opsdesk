package uk.devops.opsdesk

import java.io.IOException
import java.net.URL
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException
import org.json.JSONObject

/**
 * The WebView only asks about a certificate that Android itself does not trust. So before the page's requests go
 * out, the app makes its own connection, which only works with the accepted certificate and its key.
 */
class PinGate(private val check: () -> Seen, private val now: () -> Long) {
    sealed interface Seen {
        data object Accepted : Seen

        /** The server shows another certificate; this is its fingerprint. */
        data class Refused(val sha256: String) : Seen

        data object NoAnswer : Seen
    }

    private var last: Seen? = null
    private var at = 0L

    /** Blocks: never on the main thread. Requests that come at the same time wait for one answer. */
    @Synchronized
    fun ask(): Seen {
        val known = last
        val keep = if (known == Seen.Accepted) KEEP_MS else AGAIN_MS
        if (known != null && now() - at < keep) return known
        val seen = check()
        last = seen
        at = now()
        return seen
    }

    companion object {
        private const val KEEP_MS = 30_000L
        private const val AGAIN_MS = 2_000L
        private const val WAIT_MS = 8_000

        fun handshake(base: String, pin: String): Seen {
            val conn = URL("$base/api/health").openConnection() as HttpsURLConnection
            conn.sslSocketFactory = Tls.pinnedFactory(pin)
            conn.setHostnameVerifier { _, session -> Tls.fingerprint(session.peerCertificates[0] as X509Certificate) == pin }
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.connectTimeout = WAIT_MS
            conn.readTimeout = WAIT_MS
            return try {
                conn.connect()
                Seen.Accepted
            } catch (_: SSLException) {
                val other = Tls.look(base)
                // The accepted one can still fail: it ran out, or the connection broke off.
                if (other == null || other == pin) Seen.NoAnswer else Seen.Refused(other)
            } catch (_: IOException) {
                Seen.NoAnswer
            } finally {
                conn.disconnect()
            }
        }

        /**
         * What the page gets instead of the server's answer. An empty event stream makes it connect again by itself;
         * an error would end an open terminal.
         */
        fun instead(accept: String?): DeskFilesServed.Answer {
            if (accept?.contains("text/event-stream") == true) {
                return DeskFilesServed.Answer(200, "OK", "text/event-stream", "utf-8", ByteArray(0))
            }
            val why = JSONObject().put("code", "offline").put("message", Api.UNREACHABLE)
            val body = JSONObject().put("ok", false).put("error", why).toString()
            return DeskFilesServed.Answer(503, "Service Unavailable", "application/json", "utf-8", body.toByteArray())
        }
    }
}
