package uk.devops.opsdesk

import java.net.InetAddress
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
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

/** The same links and pages as in desktop/internal/desk/invitation. */
class InvitationTest {
    private val good = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN_-0"
    private val held = HeldCertificate.Builder().commonName("opsdesk").build()
    private val pin = Tls.fingerprint(held.certificate)
    private val server = MockWebServer()
    private lateinit var link: Invitation.Link
    private val hash = pin.replace(":", "").lowercase() // as the server writes it into the link
    private var answer: (RecordedRequest) -> MockResponse = { MockResponse().setResponseCode(500) }

    @Before
    fun up() {
        server.useHttps(HandshakeCertificates.Builder().heldCertificate(held).build().sslSocketFactory(), false)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest) = answer(request)
        }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        link = Invitation.Link("https://127.0.0.1:${server.port}", good)
    }

    @After
    fun down() = server.shutdown()

    @Test
    fun `the link that opens the app fills in the server and the name`() {
        for ((text, want) in mapOf(
            "opsdesk://join?name=anna&server=203.0.113.5" to ("https://203.0.113.5" to "anna"), // as the server's own test has it
            "opsdesk://join?name=anna&server=vpn.example.com%3A9443" to ("https://vpn.example.com:9443" to "anna"),
            " OPSDESK://join/?server=https%3A%2F%2FVPN.example.com&name=a.b-c_1\n" to ("https://vpn.example.com" to "a.b-c_1"),
            "opsdesk://join?name=anna&server=%5B2001%3Adb8%3A%3A1%5D" to ("https://[2001:db8::1]" to "anna"),
        )) {
            assertTrue(text, Invitation.isJoin(text))
            assertEquals(text, want, Invitation.join(text))
        }
        // The server leaves its usual port out: then both are tried.
        assertEquals(listOf("https://203.0.113.5", "https://203.0.113.5:8090"), Address.candidates(Invitation.join("opsdesk://join?name=anna&server=203.0.113.5").first))
    }

    @Test
    fun `anybody can make such a link, so nothing else is taken`() {
        for (text in listOf(
            "", "opsdesk:", "opsdesk://join", "https://join?server=a.example&name=anna", "opsdesk://connect?server=a.example&name=anna",
            "opsdesk://join?server=a.example", "opsdesk://join?name=anna", "opsdesk://join?server=&name=anna", "opsdesk://join?server=a.example&name=",
            "opsdesk://join?server=a.example&name=anna&password=x", "opsdesk://join?server=a.example&server=b.example&name=anna",
            "opsdesk://join?server=http%3A%2F%2Fa.example&name=anna", "opsdesk://join?server=x%40a.example&name=anna", "opsdesk://join?server=a.example%0Ab&name=anna",
            "opsdesk://join?server=a.example%2Fx&name=anna", "opsdesk://join?server=a.example&name=an%0Ana", "opsdesk://join?server=a.example&name=%3Cb%3E",
            "opsdesk://x@join?server=a.example&name=anna", "opsdesk://join/x?server=a.example&name=anna", "opsdesk://join?server=a.example&name=anna#x",
            "opsdesk://join?server=a.example&name=${"a".repeat(33)}", "opsdesk://join?server=${"a".repeat(600)}&name=anna", "opsdesk://join?server=%zz&name=anna",
        )) {
            assertThrows(text, ApiError::class.java) { Invitation.join(text) }
        }
        for (text in listOf("vpn.example.com", "vpn.example.com:8090", "https://vpn.example.com/i/$good")) assertFalse(text, Invitation.isJoin(text))
    }

    @Test
    fun `a one-time link is told from an address`() {
        assertEquals(Invitation.Link("https://vpn.example.com:8090", good), Invitation.read(" https://VPN.example.com:8090/i/${good.take(20)}\n${good.drop(20)} "))
        for (text in listOf(
            "vpn.example.com", "vpn.example.com:8090", "203.0.113.5", "https://vpn.example.com", "http://vpn.example.com/i/$good", "https://vpn.example.com/setup?token=abc",
            "opsdesk://join?server=a.example&name=anna",
        )) {
            assertNull(text, Invitation.read(text))
        }
        for (text in listOf("", good.drop(4), "$good/open", "$good?x=1")) {
            assertThrows(text, ApiError::class.java) { Invitation.read("https://vpn.example.com/i/$text") }
        }
        assertThrows(ApiError::class.java) { Invitation.read("https://x@vpn.example.com/i/$good") }
        assertEquals(pin, Invitation.read("https://vpn.example.com/i/$good#cert=$hash")?.cert)
        for (other in listOf("", "#", "#cert=", "#cert=0", "#x")) assertNull(other, Invitation.read("https://vpn.example.com/i/$good$other")?.cert)
    }

    @Test
    fun `the page of the invitation hands the whole link over`() {
        val whole = "https://vpn.example.com:8090/i/$good#cert=$hash"
        // as the server's own test has it
        val sent = "opsdesk://invite?link=https%3A%2F%2Fvpn.example.com%3A8090%2Fi%2F$good%23cert%3D$hash"
        assertEquals(whole, Invitation.handed(sent))
        assertEquals(Invitation.Link("https://vpn.example.com:8090", good, pin), Invitation.read(Invitation.handed(sent)!!))
        for (other in listOf("", "opsdesk://join?server=a.example&name=anna", "opsdesk://invite", "opsdesk://invite?x=1", "opsdesk://invite?link=a&link=b", "https://invite?link=a", "opsdesk://invite?link=%zz")) {
            assertNull(other, Invitation.handed(other))
        }
    }

    @Test
    fun `a server that nobody vouches for does not get the link`() {
        val said = assertThrows(ApiError::class.java) { Invitation.look(link) }
        assertTrue(said.message, said !is UntrustedCertificate && "nobody vouches" in said.message.orEmpty() && good !in said.message.orEmpty())
        assertThrows(UntrustedCertificate::class.java) { Invitation.open(link, "AA:BB") }
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `the certificate that the link names needs no question, and no other one will do`() {
        answer = { MockResponse().setBody("to use the VPN on <strong>home</strong>, as <strong>anna</strong>. This link shows") }
        assertEquals(Invitation.Found(person = "anna", pin = pin), Invitation.look(link.copy(cert = pin)))
        val asked = server.requestCount
        val said = assertThrows(ApiError::class.java) { Invitation.look(link.copy(cert = "AA:BB")) }
        assertTrue(said.message, said !is UntrustedCertificate && "posing" in said.message.orEmpty())
        assertEquals("nothing was sent", asked, server.requestCount)
    }

    @Test
    fun `only a name that a server can give gets into the question`() {
        answer = { MockResponse().setBody("to use the VPN on <strong>home</strong>, as <strong>you, on vpn.your-bank.example</strong>. This link shows") }
        assertThrows(ApiError::class.java) { Invitation.look(link.copy(cert = pin)) }
        for (name in listOf("pixel\n\non vpn.your-bank.example", "pc &amp; &#34;co&#34;")) {
            answer = { MockResponse().setBody("This link gives <strong>$name</strong> access") }
            assertThrows(name, ApiError::class.java) { Invitation.look(link.copy(cert = pin)) }
        }
    }

    @Test
    fun `the link alone gives this phone its device`() {
        var sent = JSONObject()
        answer = {
            assertEquals("POST /api/v1/people/join", "${it.method} ${it.path}")
            sent = JSONObject(it.body.readUtf8())
            MockResponse().setBody("""{"ok":true,"result":{"device":"pixel","person":"anna","config":"[Interface]"}}""")
        }
        val got = Invitation.enter(link, Invitation.Found(person = "anna", pin = pin), "Pixel", "android-id")!!
        assertEquals(listOf("anna", "pixel", Server(link.origin, pin)), listOf(got.person, got.device, got.server))
        assertEquals("only the public half is sent", ownKey(got.settings), sent.getString("key"))
        assertEquals(setOf("token", "device", "machine", "key"), sent.keys().asSequence().toSet())
        // The same as when the person signs in: so it is the same device again.
        assertEquals(listOf(good, "Pixel", Person.machineOf("anna", "android-id")), listOf("token", "device", "machine").map(sent::getString))
        assertNull(Invitation.enter(link, Invitation.Found(device = "tablet", pin = pin), "Pixel", "x")!!.person)

        // Servers from before this do not know the way, and then it goes as in a browser. A real no is one.
        for ((status, text) in listOf(400 to """{"ok":false,"error":{"code":"bad_request","message":"CSRF token missing or invalid"}}""",
            404 to """{"ok":false,"error":{"code":"not_found","message":"Not found."}}""", 401 to """{"error":"login required"}""")) {
            answer = { MockResponse().setResponseCode(status).setBody(text) }
            assertNull("$status", Invitation.enter(link, Invitation.Found(person = "anna", pin = pin), "Pixel", "x"))
        }
        answer = { MockResponse().setResponseCode(410).setBody("""{"ok":false,"error":{"code":"ended","message":"This invitation has expired. Ask for a new one."}}""") }
        assertTrue("expired" in assertThrows(ApiError::class.java) { Invitation.enter(link, Invitation.Found(person = "anna", pin = pin), "Pixel", "x") }.message.orEmpty())
    }

    @Test
    fun `looking says whom it is for, or why it does not work`() {
        fun page(status: Int, text: String) {
            answer = { asked ->
                assertEquals("GET /i/$good", "${asked.method} ${asked.path}")
                MockResponse().setResponseCode(status).setBody(text)
            }
        }
        page(200, "to use the VPN on <strong>home</strong>, as <strong>anna</strong>. This link shows")
        assertEquals(Invitation.Found(person = "anna", pin = pin), Invitation.look(link.copy(cert = pin)))
        page(200, "This link gives <strong>Pc-2.home</strong> access to the VPN")
        assertEquals(Invitation.Found(device = "Pc-2.home", pin = pin), Invitation.look(link.copy(cert = pin)))
        for ((status, text, says) in listOf(
            Triple(200, "This link has already been used. Ask for a new one.", "already been used"),
            Triple(200, "This link has expired. Ask for a new one.", "expired"),
            Triple(200, "This link has been revoked. Ask for a new one.", "been revoked"),
            Triple(200, "<h1>hello</h1>", "does not know"),
            Triple(404, "Not Found", "does not know"),
            Triple(302, "", "does not know"),
            Triple(429, "", "Too many"),
        )) {
            page(status, text)
            val said = assertThrows(ApiError::class.java) { Invitation.look(link.copy(cert = pin)) }.message.orEmpty()
            assertTrue(said, says in said && good !in said)
        }
    }

    @Test
    fun `opening it gives the password or the settings, once`() {
        var person = true
        var opened = 0
        answer = { asked ->
            val cookie = asked.getHeader("Cookie")
            when ("${asked.method} ${asked.path}") {
                "GET /i/$good" -> MockResponse().addHeader("Set-Cookie", "s=1=; Path=/; Secure; HttpOnly").setBody(
                    (if (person) "on <strong>home</strong>, as <strong>anna</strong>." else "This link gives <strong>pc</strong> access") +
                        """<input type="hidden" name="csrf" value="01234&#43;6789">""",
                )
                "POST /i/$good/open" -> {
                    opened++
                    assertEquals("csrf=01234%2B6789" to "s=1=", asked.body.readUtf8() to cookie)
                    MockResponse().addHeader("Set-Cookie", "s=2; Path=/").setBody(if (person) "<dt>Password</dt><dd>ABCD-EFGH</dd>" else "Scan it")
                }
                "GET /i/$good/download" -> {
                    assertEquals("s=2", cookie)
                    MockResponse().setBody("[Interface]")
                }
                else -> MockResponse().setResponseCode(404)
            }
        }
        Invitation.open(link, pin).let { assertEquals(listOf("anna", "ABCD-EFGH", "", ""), listOf(it.person, it.password, it.device, it.settings)) }
        person = false
        Invitation.open(link, pin).let { assertEquals(listOf("", "", "pc", "[Interface]"), listOf(it.person, it.password, it.device, it.settings)) }
        assertEquals(2, opened)
    }
}
