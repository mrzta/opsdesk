package uk.devops.opsdesk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ParityTest {
    @Test
    fun `text of the server is cut and cleaned`() = assertEquals("ab…", ParityLogic.clean("a\u0000bcd", 3))

    @Test
    fun `Android's own block is asked for whichever way the internet goes`() {
        val on = PhoneVpn("pixel", on = true, answered = true, traffic = TrafficMode.FULL, dnsServers = listOf("10.8.0.1"))
        for (exit in listOf(null, "", "paris")) assertTrue(ParityLogic.mayPass(on.copy(exit = exit, lockdown = false)))
        assertFalse(ParityLogic.mayPass(on.copy(lockdown = true)))
        assertFalse(ParityLogic.mayPass(on.copy(lockdown = null))) // not known: nothing is said
        assertTrue(ParityLogic.mayPass(on.copy(on = false, blocks = false))) // Android tells it only while the VPN is on, and it stays said
        assertFalse(ParityLogic.mayPass(on.copy(on = false, blocks = true)))
        assertFalse(ParityLogic.mayPass(on.copy(lockdown = true, blocks = false)))
        assertFalse(ParityLogic.mayPass(on.copy(traffic = TrafficMode.SPLIT, lockdown = false))) // the rest of the internet would be gone
        assertFalse(ParityLogic.mayPass(PhoneVpn(blocks = false)))
    }

    @Test
    fun `an update by itself waits while traffic could go past the VPN`() {
        val on = PhoneVpn("pixel", on = true, answered = true, traffic = TrafficMode.FULL)
        val all = listOf(on, on.copy(lockdown = false), on.copy(lockdown = true), on.copy(on = false), on.copy(traffic = TrafficMode.SPLIT), on.copy(lockdown = true, busy = true))
        assertEquals(listOf(false, false, true, false, true, false), all.map { ParityLogic.mayUpdate(it, wanted = true) })
        // Off for good. While it only starts again it is wanted.
        assertEquals(listOf(true, false), listOf(on.copy(on = false), on.copy(on = false, busy = true)).map { ParityLogic.mayUpdate(it, wanted = false) })
    }

    @Test
    fun `the way back is there while the new settings do not work`() {
        val phone = PhoneVpn("pixel", traffic = TrafficMode.FULL)
        assertEquals(
            listOf(false, true, false, true, false),
            listOf(phone, phone.copy(error = "No network."), phone.copy(on = true), phone.copy(on = true, late = "x"), phone.copy(on = true, error = "x")).map(ParityLogic::stuck),
        )
    }

    @Test
    fun `new settings that do not work say so, and nothing opens by itself`() {
        val firewall = "Let UDP port 51820 in."
        for (exit in listOf(null, "")) {
            val phone = PhoneVpn("pixel", on = true, traffic = TrafficMode.FULL, dnsServers = listOf("10.8.0.1"), exit = exit, connectedSinceMs = 1L, late = ParityLogic.late(TrafficMode.FULL, firewall))
            val words = FirstLogic.words(phone, 60_000L)
            assertEquals("Your server does not answer", words.title)
            assertTrue(words.line, words.line.startsWith("Nothing leaves this phone") && firewall in words.line)
            assertEquals("Tap to disconnect", words.tap)
            assertEquals(Tone.WARN, words.tone)
            assertFalse(ParityLogic.waitsLong(phone, 60_000L)) // another exit would not answer either
            assertEquals("Protected", ParityLogic.headline(phone.copy(answered = true), 2L).value)
        }
        assertFalse("Nothing leaves" in ParityLogic.late(TrafficMode.SPLIT, firewall))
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
}
