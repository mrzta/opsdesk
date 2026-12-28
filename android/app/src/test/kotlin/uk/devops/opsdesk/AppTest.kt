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

    private fun answer(body: String, status: Int = 200, cookie: String? = null) = server.enqueue(
        MockResponse().setResponseCode(status).setBody(body).apply {
            cookie?.let { addHeader("Set-Cookie", "opsdeskvpn=$it; Secure; HttpOnly; Path=/; SameSite=Lax") }
        },
    )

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
        assertTrue("TCP port 8090" in Api.closed("https://203.0.113.25:8090") && "TCP port 443" in Api.closed("https://203.0.113.25"))
        assertNull(Address.movedTo("https://a:8090", "/app/"))
        assertEquals("https://b:8090", Address.movedTo("https://a:8090", "https://b:8090/login"))
    }

    @Test
    fun `the installer's link brings the certificate`() {
        val hex = "0123456789abcdef".repeat(4)
        val shown = hex.uppercase().chunked(2).joinToString(":")
        val link = "https://203.0.113.9:8090/setup?token=abcdefgh"
        assertEquals("https://203.0.113.9:8090", Address.normalize("$link#cert=\n$hex"))
        assertEquals(shown, Address.certificate("$link#cert=$hex"))
        assertEquals(shown, Address.certificate(" $link#cert=${hex.take(20)}\n  ${hex.drop(20)} "))
        for (bad in listOf(link, "$link#", "$link#cert=${hex.drop(1)}", "$link#OPSDESK1ABC", "203.0.113.9:8090", "https://203.0.113.9/#cert=$hex")) {
            assertNull(bad, Address.certificate(bad))
        }
        // The same code that the Windows app and the installer are tested with.
        val code = java.io.File("../../desktop/internal/vpn/wire/testdata/code.txt").readText().trim()
        assertEquals("03:D6:6D:D0:88:35:C1:CA:3F:12:8C:CE:AC:D1:F3:1A:C9:41:63:09:6B:20:F4:45:AE:84:28:5B:C0:83:2D:72", Address.certificate("$link#$code"))
        assertNull(Address.certificate("$link#${code.dropLast(3)}AAA"))
    }

    @Test
    fun `an unknown certificate is refused before anything is sent`() {
        val e = assertThrows(UntrustedCertificate::class.java) { Api(base, null).start() }
        assertEquals(pin, e.sha256)
        assertFalse(e.changed)
        val other = assertThrows(UntrustedCertificate::class.java) { Api(base, "AA:BB", "secret").devices() }
        assertTrue(other.changed)
        assertEquals(0, server.requestCount)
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
            assertEquals(base, Api.first(listOf(other, base)))
            assertEquals(base, Api.first(listOf(base, other)))
            // Nobody there: the one that is OpsDesk's own, for what is said then.
            assertEquals("https://127.0.0.1:2", Api.first(listOf("https://127.0.0.1:1", "https://127.0.0.1:2")))
        } finally {
            router.shutdown()
        }
    }

    @Test
    fun `password, code, then a switch with the session's own token`() {
        answer("""{"ok":true,"csrf":"c1","no_admin":false}""", cookie = "s1")
        answer("""{"ok":true,"next":"/login/2fa"}""", cookie = "s2")
        answer("""{"ok":true,"csrf":"c2"}""")
        answer("""{"ok":false,"csrf":"c2","error":"That code is not right."}""", 401)
        answer("""{"ok":true,"next":"/"}""", cookie = "s3")
        answer("""{"ok":true,"result":{"csrf":"c3"}}""")
        answer("""{"ok":true,"result":{"name":"phone"}}""")
        val api = Api(base, pin)
        assertEquals(Next.SIGN_IN, api.start())
        assertEquals(Next.CODE, api.signIn("admin", "p&s=1 é"))
        assertEquals("That code is not right.", assertThrows(ApiError::class.java) { api.code("1") }.message)
        assertEquals(Next.DONE, api.code(" 123456 "))
        api.switch("phone", false)
        assertEquals("s3", api.cookie)

        assertNull(server.takeRequest().getHeader("Cookie"))
        server.takeRequest().let {
            assertEquals("opsdeskvpn=s1", it.getHeader("Cookie"))
            assertEquals("username=admin&password=p%26s%3D1+%C3%A9&csrf=c1", it.body.readUtf8())
        }
        repeat(2) { server.takeRequest() }
        assertEquals("code=123456&csrf=c2", server.takeRequest().body.readUtf8())
        server.takeRequest()
        server.takeRequest().let {
            assertEquals("/api/v1/ops/clients.disable", it.path)
            assertEquals("c3", it.getHeader("X-CSRF-Token"))
            assertEquals("opsdeskvpn=s3", it.getHeader("Cookie"))
            assertEquals("""{"name":"phone"}""", it.body.readUtf8())
        }
    }

    @Test
    fun `a code that comes too late asks for the password again`() {
        answer("""{"ok":true,"next":"/login"}""")
        answer("""{"ok":true,"csrf":"c9"}""")
        assertEquals(Next.SIGN_IN, Api(base, pin).code("123456"))
    }

    @Test
    fun `what goes wrong is told apart`() {
        val api = Api(base, pin, "old")
        answer("""{"error":"login required"}""", 401)
        assertThrows(SignedOut::class.java) { api.devices() }
        answer("""{"ok":true,"result":{"csrf":"c"}}""")
        answer("""{"ok":false,"error":{"code":"expired","message":"phone expired."}}""", 400)
        val expired = assertThrows(ApiError::class.java) { api.switch("phone", true) }
        assertEquals("expired" to "phone expired.", expired.code to expired.message)
        server.enqueue(MockResponse().setResponseCode(308).setHeader("Location", "https://vpn.example.org:8090/login"))
        assertEquals("https://vpn.example.org:8090", assertThrows(Moved::class.java) { api.start() }.address)
        answer("<html>a router</html>")
        assertTrue(assertThrows(ApiError::class.java) { api.start() }.message!!.startsWith("There is no OpsDesk"))
    }

    @Test
    fun `the devices of the server, by the name people see`() {
        val list = Parse.devices(JSONObject("""{"clients":[{"name":"b","display":"","ip":"10.8.0.3"},{"name":"k","display":"Ann","ip":"10.8.0.2"}]}"""))
        assertEquals(listOf(Device("Ann", "k", "10.8.0.2"), Device("b", "b", "10.8.0.3")), list)
        // The PC of a new server's link is in use: it is not the first that a phone may take over.
        val new = Parse.devices(JSONObject("""{"clients":[{"name":"first-device","display":"A PC","ip":"10.8.0.2"},{"name":"tablet","ip":"10.8.0.3"}]}"""))
        assertEquals(listOf("tablet", "first-device"), new.map { it.client })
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

    @Test
    fun `a new phone gets a name the server takes`() {
        val rule = Regex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$") // the server's rule, internal/core/clients.go
        mapOf("SM-S938B" to "sm-s938b", "Galaxy S25 Ultra 5G" to "galaxy-s25-ultr", "123" to "phone", "—" to "phone", "server" to "phone")
            .forEach { (model, name) ->
                assertEquals(name, Vpn.clientName(model))
                assertTrue(rule.matches(name))
            }
    }
}
