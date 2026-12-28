package uk.devops.opsdesk

import java.net.InetAddress
import kotlinx.coroutines.flow.MutableStateFlow
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
        override fun savedSettings() = SETTINGS
        override suspend fun replaceSettings(client: String, settings: String): String? = null
        override fun look() = Unit
        override fun straight() = exit
        override fun straightLost() = lost
        override suspend fun goStraight(exit: DirectExit?): String? {
            this.exit = exit
            return null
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
                "[Peer]", "PublicKey = $KEY", "Endpoint = 203.0.113.9:1337", "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25",
                "[Peer]", "PublicKey = $PRIVATE", "Endpoint = vpn.example.com:51820", "AllowedIPs = 10.59.171.1/32",
            ),
            all.lines(),
        )
        assertEquals(TrafficMode.FULL, PhoneLogic.parseConfigSummary(all).traffic)
        assertTrue(ParityExit.sameDevice(SETTINGS, all))
        assertEquals(EXIT, DirectExit.parse(EXIT.json()))
    }

    @Test
    fun `nothing else gets into the settings`() {
        for ((field, bad) in listOf("endpoint" to "203.0.113.9:1\nPostUp = x", "address" to "::1", "public_key" to "short", "name" to "")) {
            assertNull(field, DirectExit.parse(JSONObject(EXIT.json()).put(field, bad)))
        }
        assertNull(DirectExit.parse("{"))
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
