package uk.devops.opsdesk

import java.net.InetAddress
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ParityTest {
    @Test
    fun `what the server says`() {
        val s = ParityLogic.status(
            JSONObject(
                """{"version":"3.4.0","server_name":"home\nserver","health":{"state":"ok"},
                 "exits":{"nodes":[{"name":"paris","lost":0},{"name":"oslo","lost":90}],"devices":{}},"missing":[],"me":{}}""",
            ),
        )
        assertEquals("home server", s.name)
        assertEquals(setOf("oslo"), s.lostExits)
        assertEquals("Connected", ParityLogic.server(s, true).second)
        assertEquals("Not connected", ParityLogic.server(s, false).second)
        assertEquals("Some parts could not be read", ParityLogic.server(s.copy(missing = setOf("exits")), true).second)
        assertEquals("ab…", ParityLogic.clean("a\u0000bcd", 3))
    }

    @Test
    fun `Android's own block is asked for whichever way the internet goes`() {
        val on = PhoneVpn("pixel", on = true, answered = true, traffic = TrafficMode.FULL, dnsServers = listOf("10.8.0.1"))
        for (exit in listOf(null, "", "paris")) assertTrue(ParityLogic.mayPass(on.copy(exit = exit, lockdown = false)))
        assertFalse(ParityLogic.mayPass(on.copy(lockdown = true)))
        assertFalse(ParityLogic.mayPass(on.copy(lockdown = null))) // not known: nothing is said
    }

    @Test
    fun `where the internet goes`() {
        val on = PhoneVpn("pixel", on = true, answered = true, traffic = TrafficMode.FULL, dnsServers = listOf("10.8.0.1"))
        fun value(phone: PhoneVpn, exit: String? = "", lost: Boolean = false) = ParityLogic.internet(phone, exit, lost).let { "${it.value}/${it.sub}" }
        assertEquals("Through the VPN/Through your server", value(on))
        assertEquals("Through paris/Leaves from the exit node", value(on, "paris"))
        assertEquals("Through paris/It does not answer", value(on, "paris", true))
        assertEquals("Connecting/Not protected yet", value(on.copy(answered = false)))
        assertEquals("Not through the VPN/Direct connection", value(on.copy(on = false), "paris"))
        assertTrue(value(on.copy(traffic = TrafficMode.SPLIT)).startsWith("Not through the VPN/"))

        val since = on.copy(connectedSinceMs = 1L)
        assertEquals(Fact("Protected", "Connected just now"), ParityLogic.headline(since, 30_000L))
        assertEquals(Fact("Protected", "Connected for 2 min"), ParityLogic.headline(since, 120_001L))
        assertEquals("Reconnecting…", ParityLogic.headline(on.copy(answered = false, lastHandshakeMs = 1L), 2L).value)
        assertEquals("Not protected", ParityLogic.headline(on.copy(on = false), 2L).value)
        assertEquals("Switching off…", ParityLogic.headline(on.copy(busy = true), 2L).value)
        assertEquals("Reconnecting…", ParityLogic.headline(on.copy(busy = true), 2L, applying = true).value)
        assertEquals(
            listOf(Tone.OK, Tone.WARN, Tone.BAD, Tone.IDLE, Tone.IDLE, Tone.WARN, Tone.BAD, Tone.IDLE),
            listOf(
                on,
                on.copy(answered = false),
                on.copy(answered = false, lockdown = true),
                on.copy(on = false),
                on.copy(busy = true),
                on.copy(on = false, busy = true),
                on.copy(on = false, error = "No"),
                PhoneVpn(),
            ).map { ParityLogic.tone(it) },
        )

        // A file without a DNS server, or with only a search domain: the names go past the VPN, and that is no "Protected".
        for (dns in listOf(emptyList(), listOf("example.org"))) {
            val open = since.copy(dnsServers = dns)
            val title = "Connected, but names are not protected"
            assertEquals(listOf(title, title), listOf(ParityLogic.headline(open, 9L).value, FirstLogic.words(open, 9L).title))
            assertEquals(Tone.WARN, ParityLogic.tone(open))
            assertEquals("Protected", ParityLogic.headline(open.copy(traffic = TrafficMode.SPLIT), 9L).value)
        }

        val node = ExitNode("paris", alive = false, lostSeconds = 90, devices = emptyList())
        val links = LinksSnapshot(listOf(node), mapOf("pixel" to "paris"), emptySet(), emptySet(), emptyMap(), listOf(ExitDevice("pixel", true)))
        val state = ExitUiState(snapshot = links, lastKnownExit = "paris", result = "Done")
        assertEquals("paris" to true, ParityLogic.exitNow(state, "pixel"))
        assertEquals("" to false, ParityLogic.exitNow(state.copy(snapshot = links.copy(home = setOf("pixel"))), "pixel"))
        assertEquals("paris" to false, ParityLogic.exitNow(ExitUiState(lastKnownExit = "paris"), "pixel"))
        assertTrue(ParityLogic.exitLine(state, "pixel", true).contains("not answering"))
        assertEquals("Done", ParityLogic.exitLine(state.copy(snapshot = links.copy(nodes = listOf(node.copy(alive = true, lostSeconds = 0)))), "pixel", true))
        assertEquals("Connect to choose another exit node.", ParityLogic.exitLine(state, "pixel", false))
        val last = ParityLogic.exitOptions(ExitUiState(lastKnownExit = "paris"), "pixel")
        assertEquals(listOf("paris"), last.map { it.node })
        assertEquals(listOf(Tone.IDLE), ParityLogic.exitRows(last, TrafficMode.FULL, read = false).map { it.tone })
        assertTrue(ParityLogic.exitBad(state, "pixel", true))
        assertFalse(ParityLogic.exitBad(state, "pixel", false))
        assertFalse(ParityLogic.exitBad(state.copy(changing = true), "pixel", true))

        val options = PhoneLogic.exitOptions(links, "pixel")
        val rows = ParityLogic.exitRows(options, TrafficMode.FULL, mapOf("paris" to "81.2.69.160"))
        assertEquals(listOf("Your server", "paris"), rows.map { it.name })
        assertEquals(listOf("Through your server", "Not answering"), rows.map { it.state })
        assertEquals(listOf("", "81.2.69.160"), rows.map { it.address })
        assertEquals(listOf(null, Tone.BAD), rows.map { it.tone })
        assertEquals(listOf("Not through the VPN", "Changing…"), ParityLogic.exitRows(options, TrafficMode.SPLIT, changingTo = "paris").map { it.state })

        assertEquals("Your internet now leaves through paris (81.2.69.160).", ParityLogic.exitNews("paris", "81.2.69.160", TrafficMode.FULL))
        assertEquals("Your internet now leaves through your server.", ParityLogic.exitNews("", "", TrafficMode.FULL))
        assertTrue(ParityLogic.exitNews("", "", TrafficMode.SPLIT).startsWith("No exit node."))
        assertEquals("81.2.69.160", ParityLogic.publicAddress("81.2.69.160:51820"))
        assertEquals("2a00:1450::1", ParityLogic.publicAddress("[2a00:1450::1]:51820"))
        listOf("", "(none)", "10.0.0.2:1", "192.168.1.4:1", "100.64.0.1:1", "172.20.0.1:1", "a.example.org:1", "[fe80::1]:1", "[2001:db8::1]:1")
            .forEach { assertEquals(it, "", ParityLogic.publicAddress(it)) }
    }

    @Test
    fun `only this phone's own settings`() {
        val mine = "[Interface]\nPrivateKey = one=\nAddress = 10.8.0.2/32\n[Peer]\nAllowedIPs = 10.8.0.0/24\n"
        assertTrue(ParityExit.sameDevice(mine, mine.replace("10.8.0.0/24", "0.0.0.0/0, ::/0")))
        assertFalse(ParityExit.sameDevice(mine, mine.replace("one=", "two=")))
        assertFalse(ParityExit.sameDevice(null, mine))
        assertFalse(ParityExit.sameDevice("[Interface]\n", "[Interface]\n"))
    }

    @Test
    fun `the accepted certificate before the page's requests`() {
        val held = HeldCertificate.Builder().commonName("opsdesk").build()
        val pin = Tls.fingerprint(held.certificate)
        val server = MockWebServer()
        server.useHttps(HandshakeCertificates.Builder().heldCertificate(held).build().sslSocketFactory(), false)
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        val base = "https://127.0.0.1:${server.port}"
        try {
            assertEquals(PinGate.Seen.Accepted, PinGate.handshake(base, pin))
            assertEquals(PinGate.Seen.Refused(pin), PinGate.handshake(base, "AA:BB"))
        } finally {
            server.shutdown()
        }
        assertEquals(PinGate.Seen.NoAnswer, PinGate.handshake(base, pin))

        var now = 0L
        var asked = 0
        var next: PinGate.Seen = PinGate.Seen.Accepted
        val gate = PinGate({ asked++; next }, { now })
        repeat(3) { gate.ask() }
        assertEquals(1, asked)
        next = PinGate.Seen.Refused("AA:BB")
        now = 30_000
        assertEquals(next, gate.ask())
        next = PinGate.Seen.Accepted
        now += 2_000
        assertEquals(next, gate.ask())

        assertEquals(200, PinGate.instead("text/event-stream").status)
        assertEquals(503, PinGate.instead("*/*").status)
    }
}
