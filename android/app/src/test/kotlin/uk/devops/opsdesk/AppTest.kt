package uk.devops.opsdesk

import java.net.InetAddress
import java.security.MessageDigest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class AppTest {
    private val held = HeldCertificate.Builder().commonName("opsdesk").build() // names no address, like a self-made one
    private val pin = Tls.fingerprint(held.certificate)
    private val server = MockWebServer()
    private lateinit var base: String

    @Before
    fun up() {
        server.useHttps(HandshakeCertificates.Builder().heldCertificate(held).build().sslSocketFactory(), false)
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        base = "https://127.0.0.1:${server.port}"
    }

    @After
    fun down() = server.shutdown()

    private fun answer(body: String, status: Int = 200) = server.enqueue(MockResponse().setResponseCode(status).setBody(body))

    @Test
    fun addresses() {
        assertEquals("https://192.168.1.10:8090", Address.normalize(" 192.168.1.10 "))
        assertEquals("https://vpn.example.org:9000", Address.normalize("VPN.example.org:9000"))
        assertEquals("https://vpn.example.org", Address.normalize("https://vpn.example.org/app/devices"))
        listOf("", "http://vpn.example.org", "a b", "ftp://x", "user@host", "host:99999").forEach {
            assertNull(it, Address.normalize(it))
        }
        assertEquals(listOf("https://203.0.113.25:8090"), Address.candidates("203.0.113.25"))
        assertEquals(listOf("https://203.0.113.25", "https://203.0.113.25:8090"), Address.candidates("https://203.0.113.25/"))
        for (one in listOf("https://203.0.113.25:9000", "https://203.0.113.25:443", "203.0.113.25:443")) assertEquals(one, 1, Address.candidates(one).size)
        assertEquals(emptyList<String>(), Address.candidates("a b"))
        assertNull(Address.movedTo("https://a:8090", "/app/"))
        assertEquals("https://b:8090", Address.movedTo("https://a:8090", "https://b:8090/login"))
    }

    @Test
    fun `a new server's link is for the browser`() {
        assertTrue(Address.isLink("https://203.0.113.9:8090/setup?token=abc#cert=0"))
        assertTrue(Address.isLink(" https://203.0.113.9:8090/set\nup?token=abc"))
        assertFalse(Address.isLink("https://203.0.113.9:8090"))
    }

    @Test
    fun `an address without a port finds OpsDesk behind something else`() {
        val router = MockWebServer()
        router.useHttps(HandshakeCertificates.Builder().heldCertificate(held).build().sslSocketFactory(), false)
        router.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            val other = "https://127.0.0.1:${router.port}"
            repeat(2) { router.enqueue(MockResponse().setBody("<html>a router</html>")) }
            repeat(2) { answer("""{"ok":true,"csrf":"c1"}""") }
            for (tries in listOf(listOf(other, base), listOf(base, other))) assertEquals(base to pin, Api.find(tries).let { it.base to it.pin })
            // Nobody there: the port that has to be open is OpsDesk's own.
            val said = assertThrows(ApiError::class.java) { Api.find(listOf("https://127.0.0.1", "https://127.0.0.1:2")) }.message.orEmpty()
            assertTrue(said, "TCP port 2 open" in said)
        } finally {
            router.shutdown()
        }
    }

    @Test
    fun `an unknown certificate is refused before anything is sent`() {
        assertEquals(pin, assertThrows(UntrustedCertificate::class.java) { Api(base, null).start() }.sha256)
        assertThrows(UntrustedCertificate::class.java) { Api(base, "AA:BB").get("/x") }
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `what goes wrong is told apart`() {
        val api = Api(base, pin)
        answer("""{"error":"login required"}""", 401)
        assertThrows(SignedOut::class.java) { api.get("/x") }
        answer("""{"ok":false,"error":{"code":"expired","message":"phone expired."}}""", 400)
        val expired = assertThrows(ApiError::class.java) { api.post("/x", JSONObject()) }
        assertEquals("expired" to "phone expired.", expired.code to expired.message)
        server.enqueue(MockResponse().setResponseCode(308).setHeader("Location", "https://vpn.example.org:8090/login"))
        assertTrue("https://vpn.example.org:8090" in assertThrows(ApiError::class.java) { api.start() }.message!!)
        answer("<html>a router</html>")
        assertTrue(assertThrows(ApiError::class.java) { api.start() }.message!!.startsWith("There is no OpsDesk"))
    }

    @Test
    fun `an update waits a day before it installs by itself`() {
        val hour = 3600_000L
        val start = 1_800_000_000_000L
        val since = Updater.seen(null, 0, "4.16.0", start)
        assertEquals(start, since)
        for ((h, want) in listOf(0L to false, 23L to false, 24L to true, 900L to true)) {
            assertEquals("after $h hours", want, Updater.ripe(Updater.seen("4.16.0", since, "4.16.0", start + h * hour), start + h * hour))
        }
        // Another version waits by itself, also the one before when the later one was taken back.
        val later = start + 30 * hour
        assertEquals(later, Updater.seen("4.16.0", since, "99.0.0", later))
        assertEquals(later + hour, Updater.seen("99.0.0", later, "4.16.0", later + hour))
        assertEquals(0L, Updater.seen("99.0.0", later, null, later + hour))
        // Known from before this rule, or by a clock that ran ahead: the day starts now. Nothing known is never ripe.
        assertEquals(later, Updater.seen("4.16.0", 0, "4.16.0", later))
        assertEquals(later, Updater.seen("4.16.0", later + 9000 * hour, "4.16.0", later))
        assertFalse(Updater.ripe(0, later))
    }

    @Test
    fun `only a finished, newer release of this app is an update`() {
        fun rel(tag: String, extra: String = "", vararg files: String) =
            """{"tag_name":"$tag"$extra,"assets":[${files.joinToString { """{"name":"$it"}""" }}]}"""
        val feed = listOf(
            rel("desktop-v9.0.0", "", "OpsDesk-VPN-9.0.0-x64.msi", "SHA256SUMS"),
            rel("android-v1.10.0", "", "OpsDesk-VPN-1.10.0.apk", "SHA256SUMS"),
            rel("android-v1.9.0", "", "OpsDesk-VPN-1.9.0.apk", "SHA256SUMS"),
            rel("android-v2.0.0", ""","draft":true""", "OpsDesk-VPN-2.0.0.apk", "SHA256SUMS"),
            rel("android-v2.1.0", ""","prerelease":true""", "OpsDesk-VPN-2.1.0.apk", "SHA256SUMS"),
            rel("android-v2.2.0", "", "OpsDesk-VPN-2.2.0.apk"),
            rel("android-v3", "", "OpsDesk-VPN-3.apk", "SHA256SUMS"),
        ).joinToString(",", "[", "]")
        assertEquals(Release("1.10.0", "OpsDesk-VPN-1.10.0.apk"), Updater.newest(feed, "1.9.0"))
        assertNull(Updater.newest(feed, "1.10.0"))
        assertNull(Updater.newest("[]", "1.0.0"))
    }

    @Test
    fun `a download must match its own line of the checksums`() {
        val abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        val sha = { text: String -> MessageDigest.getInstance("SHA-256").digest(text.toByteArray()) }
        val file = sha("abc")
        assertTrue(Updater.matches(file, "$abc  app.apk\n", "app.apk"))
        assertTrue(Updater.matches(file, "00  other.apk\r\n$abc *app.apk\r\n", "app.apk"))
        assertFalse(Updater.matches(file, "$abc  other.apk\n", "app.apk"))
        assertFalse(Updater.matches(sha("abd"), "$abc  app.apk\n", "app.apk"))
        assertFalse(Updater.matches(file, "", "app.apk"))
    }
}
