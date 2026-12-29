package uk.devops.opsdesk

import java.net.InetAddress
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** This phone's own way to an exit node, against a server that answers like OpsDesk. */
class DirectExitTest {
    private val server = MockWebServer()

    private class Phone : ExitLink {
        override val phone = MutableStateFlow(PhoneVpn("pixel", on = true, answered = true, traffic = TrafficMode.FULL))
        var exit: DirectExit? = null
        var lost = false
        var said = ""

        /** Whether the internet could go through the server at any moment. */
        var opened = false
        override fun savedSettings() = SETTINGS
        override suspend fun replaceSettings(client: String, settings: String): String? = null
        override fun look() = Unit
        override fun straight() = exit
        override fun straightLost() = exit?.held == true && exit?.name != "" || lost
        override suspend fun goStraight(exit: DirectExit?): String? {
            this.exit = exit
            opened = opened || exit == null
            if (exit?.held == false) lost = false
            return null
        }

        override fun trouble(why: String) {
            said = why
        }
    }

    private val phone = Phone()
    private lateinit var api: DeviceApi

    @Before
    fun up() {
        val held = HeldCertificate.Builder().commonName("opsdesk").build()
        server.useHttps(HandshakeCertificates.Builder().heldCertificate(held).build().sslSocketFactory(), false)
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        api = DeviceApi(phone, "127.0.0.1", "127.0.0.1", listOf(server.port))
        DeviceApi.lastTry = 0L
        // The first connection only looks at the certificate and is refused by the app itself.
    }

    @After
    fun down() = server.shutdown()

    private fun says(result: String) = server.enqueue(MockResponse().setBody("""{"ok":true,"result":$result}"""))

    @Test
    fun `the settings have the exit node for everything and the server for itself`() {
        val all = EXIT.into(SETTINGS)
        assertEquals(
            listOf(
                "[Interface]", "PrivateKey = $PRIVATE", "Address = 10.20.30.41/32, 10.59.171.2/32", "DNS = 10.0.0.243",
                "[Peer]", "PublicKey = $KEY", "Endpoint = 203.0.113.9:1337", "AllowedIPs = 0.0.0.0/0, ::/0, 10.0.0.243/32", "PersistentKeepalive = 25",
                "[Peer]", "PublicKey = $PRIVATE", "Endpoint = vpn.example.com:51820", "AllowedIPs = 10.59.171.1/32",
            ),
            all.lines(),
        )
        assertEquals(TrafficMode.FULL, PhoneLogic.parseConfigSummary(all).traffic)
        assertTrue(ParityExit.sameDevice(SETTINGS, all))
        assertEquals(EXIT, DirectExit.saved(EXIT.json()))
        assertEquals(2, Vpn.parse(all).peers.size)
    }

    @Test
    fun `the networks behind the server go there and never the internet`() {
        val home = EXIT.copy(networks = listOf("10.59.171.0/24", "192.168.0.0/23"))
        assertEquals("AllowedIPs = 10.59.171.1/32, 10.59.171.0/24, 192.168.0.0/23", home.into(SETTINGS).lines().last())
        assertEquals(home, DirectExit.saved(home.json()))
        for (bad in listOf("0.0.0.0/0", "0.0.0.0/1", "8.8.8.0/24", "10.0.0.0/7", "172.32.0.0/16", "192.168.0.0/15", "192.168.1.0/24, 0.0.0.0/0", "::/0", "300.1.1.1/24", "10.1.1.999/24", "")) {
            assertEquals(bad, EXIT, DirectExit.saved(EXIT.copy(networks = listOf(bad)).json()))
        }
        // A PC shares its network from now on, or no longer: this phone connects once more, with the same key.
        phone.exit = EXIT
        me(before = "PIA-Belgium", networks = home.networks)
        says("""{"exit":"PIA-Belgium","direct":${home.json()}}""")
        api.read("links.list")
        assertEquals(home, phone.exit)
        server.takeRequest()
        assertTrue("\"one_tunnel\":true" in server.takeRequest().body.readUtf8())
        DeviceApi.lastTry = 0L
        me(before = "PIA-Belgium", networks = home.networks)
        api.read("links.list")
        assertEquals("nothing new, and it connected again", 3, server.requestCount)
        assertFalse(phone.opened)
    }

    @Test
    fun `until the exit node is there only the server itself is reached`() {
        val closed = DirectExit("PIA-Belgium").into(SETTINGS)
        assertEquals(
            listOf(
                "[Interface]", "PrivateKey = $PRIVATE", "Address = 10.59.171.2/32", "DNS = 192.0.2.53",
                "[Peer]", "PublicKey = ${DirectExit.NOBODY}", "AllowedIPs = 0.0.0.0/0, ::/0",
                "[Peer]", "PublicKey = $PRIVATE", "Endpoint = vpn.example.com:51820", "AllowedIPs = 10.59.171.1/32",
            ),
            closed.lines(),
        )
        val peers = Vpn.parse(closed).peers
        assertFalse(peers.first { it.publicKey.toBase64() == DirectExit.NOBODY }.endpoint.isPresent)
        assertEquals(listOf("10.59.171.1/32"), peers.first { it.endpoint.isPresent }.allowedIps.map { it.toString() })
        // Not known at all is as closed, except for a phone whose internet never goes through the VPN.
        assertEquals(closed, DirectExit("").into(SETTINGS))
        val own = SETTINGS.replace("0.0.0.0/0, ::/0", "10.59.171.0/24")
        assertEquals(own, DirectExit("").into(own))
        assertEquals(TrafficMode.FULL, PhoneLogic.parseConfigSummary(DirectExit("PIA-Belgium").into(own)).traffic)
        assertTrue("Address = fd00::2/64" in DirectExit("").into(SETTINGS.replace("10.59.171.2/24, ", "")))
        // Only "no exit node" opens it. What can't be read does not.
        assertNull(DirectExit.saved(null))
        for (bad in listOf("{", "{}", """{"name":"PIA","public_key":"short"}""")) assertEquals(DirectExit(""), DirectExit.saved(bad))
        assertEquals(DirectExit("PIA"), DirectExit.saved(DirectExit("PIA").json()))
        assertEquals("51820", DirectExit.port(SETTINGS))
    }

    private fun me(exit: String = "", before: String = "", can: Boolean = true, networks: List<String> = emptyList()) = says(
        """{"me":{"exit":"$exit","direct_exit":"$before","can_set_exit":$can,"choices":["PIA-Belgium","office"],"direct":["PIA-Belgium"],"networks":${JSONArray(networks)}}}""",
    )

    @Test
    fun `a new phone asks first and goes straight there`() {
        for ((exit, before) in listOf("PIA-Belgium" to "", "" to "PIA-Belgium")) {
            DeviceApi.lastTry = 0L
            phone.exit = DirectExit("")
            me(exit, before)
            says("""{"exit":"PIA-Belgium","direct":${EXIT.json()}}""")
            assertEquals("PIA-Belgium", PhoneLogic.parseLinks(api.read("links.list")).exits["pixel"])
            assertEquals(EXIT, phone.exit)
            assertFalse("the server had it for a moment", phone.opened)
        }
    }

    @Test
    fun `a new phone waits closed until the answer is clear`() {
        phone.exit = DirectExit("")
        me(can = false)
        assertThrows(ApiError::class.java) { api.read("links.list") }
        assertTrue("could not say" in phone.said)
        server.enqueue(MockResponse().setResponseCode(502).setBody("<html>"))
        assertThrows(ApiError::class.java) { api.read("links.list") }
        assertEquals(DirectExit(""), phone.exit)
        assertFalse(phone.opened)

        // "Your server", or an exit node that only the server reaches: then it opens.
        for (exit in listOf("", "office")) {
            phone.exit = DirectExit("")
            me(exit)
            api.read("links.list")
            assertNull(exit, phone.exit)
        }
        // A server that does not know the question, or something else at its address: only the person opens it.
        for (status in listOf(404, 401)) {
            phone.exit = DirectExit("")
            phone.opened = false
            server.enqueue(MockResponse().setResponseCode(status).setBody("""{"ok":false,"error":{"code":"not_found","message":"No."}}"""))
            assertThrows(ApiError::class.java) { api.read("links.list") }
            assertEquals(DirectExit(""), phone.exit)
            assertFalse("$status let it out through the server", phone.opened)
            assertTrue(phone.said, "go out through your server" in phone.said)
        }
    }

    @Test
    fun `an exit node chosen on the page of the server counts for this phone at once`() {
        me(before = "PIA-Belgium") // the server carries nothing of this phone from then on
        says("""{"exit":"PIA-Belgium","direct":${EXIT.json()}}""")
        assertNull(phone.exit) // "Your server" until now
        api.read("links.list")
        assertEquals(EXIT, phone.exit)
        assertFalse(phone.opened)
        repeat(2) { assertEquals("1", server.takeRequest().getHeader("X-OpsDesk-Straight")) }
        // One that goes to another exit node by itself keeps its own.
        DeviceApi.lastTry = 0L
        val paris = EXIT.copy(name = "PIA-Paris")
        phone.exit = paris
        me(before = "PIA-Belgium")
        api.read("links.list")
        assertEquals(paris, phone.exit)
        assertEquals(3, server.requestCount)
    }

    @Test
    fun `the server is asked every minute for as long as the VPN is on`() = runBlocking<Unit> {
        for (wellAll in listOf(true, false)) {
            var now = 0L
            val asked = mutableListOf(0L)
            try {
                tend({ now }, { !wellAll }, {}, { asked += now }, {}) {
                    now += it
                    if (now > 24 * 60 * 60_000L) throw CancellationException()
                }
            } catch (_: CancellationException) {
                // A day later the VPN is switched off.
            }
            assertTrue("asked ${asked.size} times", asked.size >= 24 * 60 && asked.zipWithNext().all { (a, b) -> b - a <= 60_000L })
        }
    }

    @Test
    fun `all traffic in pieces is all traffic`() {
        val pieces = SETTINGS.replace("0.0.0.0/0, ::/0", "0.0.0.0/2, 64.0.0.0/2, 128.0.0.0/2, 192.0.0.0/2")
        assertEquals(DirectExit("").into(SETTINGS), DirectExit("").into(pieces))
        // Android lets IPv6 out past a VPN that does not name it.
        assertTrue(PhoneLogic.withIpv6(pieces).endsWith("192.0.0.0/2, ::/0\n"))
        assertEquals(SETTINGS, PhoneLogic.withIpv6(SETTINGS))
        val own = SETTINGS.replace("0.0.0.0/0, ::/0", "10.59.171.0/24")
        assertEquals(own, PhoneLogic.withIpv6(own))
    }

    @Test
    fun `from the choice on nothing goes through the server`() {
        fun choose(node: String) {
            api.change("links.set_exit", JSONObject().put("device", "pixel").put("node", node))
        }
        me()
        api.read("links.list")
        phone.opened = false
        // The provider refuses: it stays closed, says why, and is tried again.
        val refused = MockResponse().setResponseCode(502).setBody("""{"ok":false,"error":{"code":"provider_failed","message":"PIA is away."}}""")
        server.enqueue(refused)
        assertEquals("PIA is away.", assertThrows(ApiError::class.java) { choose("PIA-Belgium") }.message)
        assertEquals(DirectExit("PIA-Belgium"), phone.exit)
        assertEquals("PIA is away.", phone.said)
        me()
        says("""{"exit":"PIA-Belgium","direct":${EXIT.json()}}""")
        api.read("links.list")
        assertEquals(EXIT, phone.exit)

        // It stops answering, and is made known again with the same key: the connection itself is not touched.
        phone.lost = true
        DeviceApi.lastTry = 0L
        me()
        server.enqueue(refused)
        val links = PhoneLogic.parseLinks(api.read("links.list"))
        assertEquals(EXIT, phone.exit)
        assertTrue(PhoneLogic.exitRoute(links, "pixel").bad)
        assertFalse("the server had it for a moment", phone.opened)

        // Your server is the person's choice, also for a phone that can't ask it.
        says("""{"exit":""}""")
        choose("")
        assertNull(phone.exit)
        phone.exit = DirectExit("")
        server.enqueue(MockResponse().setResponseCode(502).setBody("<html>"))
        choose("")
        assertNull(phone.exit)
    }

    @Test
    fun `nothing else gets into the settings`() {
        for ((field, bad) in listOf("endpoint" to "203.0.113.9:1\nPostUp = x", "address" to "::1", "public_key" to "short", "name" to "")) {
            assertNull(field, DirectExit.parse(JSONObject(EXIT.json()).put(field, bad)))
        }
    }

    @Test
    fun `an exit node is chosen without a sign-in and its key stays here`() {
        says("""{"exit":"PIA-Belgium","direct":${EXIT.json()}}""")
        api.change("links.set_exit", JSONObject().put("device", "pixel").put("node", "PIA-Belgium"))
        assertEquals(EXIT, phone.exit)
        val sent = server.takeRequest()
        val body = sent.body.readUtf8()
        assertEquals("/api/v1/device/exit", sent.path)
        assertEquals("1", sent.getHeader("X-OpsDesk-Device"))
        assertEquals("1", sent.getHeader("X-OpsDesk-Straight"))
        assertNull(sent.getHeader("Cookie"))
        assertEquals(DeviceApi.publicKey(SETTINGS), JSONObject(body).getString("public_key"))
        assertFalse(PRIVATE in body)

        says("""{"device":"x","me":{"exit":"","choices":["PIA-Belgium","office"],"direct":["PIA-Belgium"]}}""")
        val links = PhoneLogic.parseLinks(api.read("links.list"))
        assertEquals("PIA-Belgium", links.exits["pixel"])
        assertEquals(listOf(true, false), links.exitNodes.map { it.direct })

        // It never falls back to the server by itself.
        says("""{"exit":"PIA-Belgium"}""")
        try {
            api.change("links.set_exit", JSONObject().put("device", "pixel").put("node", "PIA-Belgium"))
            fail("it went through the server")
        } catch (e: ApiError) {
            assertEquals(EXIT, phone.exit)
        }

        // One that only the server reaches: this phone's own connection ends.
        says("""{"exit":"office"}""")
        api.change("links.set_exit", JSONObject().put("device", "pixel").put("node", "office"))
        assertNull(phone.exit)
    }

    @Test
    fun `an old server is told apart from a refusal`() {
        for ((status, code) in listOf(401 to "old_server", 404 to "old_server", 403 to "forbidden")) {
            server.enqueue(MockResponse().setResponseCode(status).setBody("""{"ok":false}"""))
            try {
                api.read("links.list")
                fail("$status")
            } catch (e: ApiError) {
                assertEquals(code, e.code)
            }
        }
    }

    private companion object {
        const val PRIVATE = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
        const val KEY = "AgIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
        val EXIT = DirectExit("PIA-Belgium", KEY, "203.0.113.9:1337", "10.20.30.41", listOf("10.0.0.243"))
        const val SETTINGS = "[Interface]\nPrivateKey = $PRIVATE\nAddress = 10.59.171.2/24, fd00::2/64\nDNS = 10.59.171.1\n\n" +
            "[Peer]\nPublicKey = $PRIVATE\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
    }
}
