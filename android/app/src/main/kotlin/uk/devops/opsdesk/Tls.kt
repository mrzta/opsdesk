package uk.devops.opsdesk

import android.annotation.SuppressLint
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

/**
 * A new OpsDesk server has a self-signed certificate. Android's own checks apply unless the user has
 * compared the certificate's fingerprint and accepted it; then exactly that certificate is trusted.
 */
object Tls {
    fun fingerprint(cert: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString(":") { "%02X".format(it) }

    /** Trusts only the certificate with this fingerprint, while it is valid. */
    @SuppressLint("CustomX509TrustManager")
    class Pinned(private val sha256: String) : X509TrustManager {
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            val leaf = chain.firstOrNull() ?: throw CertificateException("no certificate")
            leaf.checkValidity()
            if (fingerprint(leaf) != sha256) throw CertificateException("not the accepted certificate")
        }

        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
            throw CertificateException("not a server")

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    /** Notes the certificate and then refuses it, so nothing is ever sent over this connection. */
    @SuppressLint("CustomX509TrustManager")
    private class Look : X509TrustManager {
        var seen: X509Certificate? = null

        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            seen = chain.firstOrNull()
            throw CertificateException("only looking")
        }

        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
            throw CertificateException("not a server")

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private fun factory(trust: X509TrustManager): SSLSocketFactory =
        SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }.socketFactory

    fun pinnedFactory(sha256: String): SSLSocketFactory = factory(Pinned(sha256))

    /** A request to a server of a person, not sent yet. What is sent goes to this address only. */
    fun open(address: String, pin: String?): HttpsURLConnection {
        val conn = URL(address).openConnection() as HttpsURLConnection
        if (pin != null) {
            conn.sslSocketFactory = pinnedFactory(pin)
            // The one certificate is the proof, also when it names another address.
            conn.setHostnameVerifier { _, session -> fingerprint(session.peerCertificates[0] as X509Certificate) == pin }
        }
        conn.instanceFollowRedirects = false
        conn.useCaches = false
        conn.connectTimeout = Api.TIMEOUT_MS
        conn.readTimeout = Api.TIMEOUT_MS
        conn.setRequestProperty("User-Agent", "OpsDesk VPN for Android")
        return conn
    }

    /** The fingerprint of the certificate the server shows, or null when it can't be read. */
    fun look(base: String): String? {
        val look = Look()
        val conn = URL("$base/api/health").openConnection() as HttpsURLConnection
        conn.sslSocketFactory = factory(look)
        conn.connectTimeout = Api.TIMEOUT_MS
        conn.readTimeout = Api.TIMEOUT_MS
        try {
            conn.connect()
        } catch (_: java.io.IOException) {
            // Always: the certificate is refused on purpose.
        } finally {
            conn.disconnect()
        }
        return look.seen?.let(::fingerprint)
    }

    /** The same over a connection that is there already, which is used up by it. */
    fun look(over: Socket, host: String, port: Int): String? {
        val look = Look()
        try {
            (factory(look).createSocket(over, host, port, true) as SSLSocket).startHandshake()
        } catch (_: java.io.IOException) {
            // Always: the certificate is refused on purpose.
        }
        return look.seen?.let(::fingerprint)
    }
}
