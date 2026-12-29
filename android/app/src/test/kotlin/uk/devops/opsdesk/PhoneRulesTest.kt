package uk.devops.opsdesk

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test

class PhoneRulesTest {
    @Test
    fun `links ignore missing wrong typed and overlong fields`() {
        val answer = JSONObject(
            """{
              "nodes":[null,{"name":17,"exit":"yes","alive":"yes","lost":"bad","devices":[17,null,"ok"]},{"name":"lan","exit":false}],
              "exits":[{"pixel":"wrong"}],"fallback":{},"home":"pixel","dns":{"pixel":{"ok":"yes","text":123}},
              "devices":[null,{"name":17,"full":"yes"},{"name":"X\u0000Y\u0000Z","full":true}]
            }""",
        )
        val snap = PhoneLogic.parseLinks(answer)
        assertEquals(emptyList<ExitNode>(), snap.nodes)
        assertEquals(emptyMap<String, String>(), snap.exits)
        assertEquals(emptySet<String>(), snap.home)
        assertEquals(emptyMap<String, ExitDns>(), snap.dns)
        assertEquals(listOf("X Y Z"), snap.devices.map { it.name })
        assertTrue(snap.devices.single().full)
    }

    @Test
    fun `the other devices have names, and a wrong one costs only itself`() {
        assertEquals(null, PhoneLogic.parseLinks(JSONObject("{}")).others)
        val others = PhoneLogic.parseLinks(
            JSONObject(
                """{"names":[{"name":"lenovo.internal","address":"10.8.0.2","device":"Lenovo"},{"name":"a b","address":"10.8.0.3"},
                  {"name":"x.internal","address":"http://evil"},null,7,{"name":"printer.internal","address":"192.168.1.20","device":""}]}""",
            ),
        ).others.orEmpty()
        assertEquals(listOf(OtherDevice("lenovo.internal", "10.8.0.2", "Lenovo"), OtherDevice("printer.internal", "192.168.1.20", "")), others)
        assertEquals("lenovo.internal", FirstLogic.toUse(others[0], direct = false))
        assertEquals("10.8.0.2", FirstLogic.toUse(others[0], direct = true)) // the names are asked at the exit, which does not know this one
        assertEquals(listOf("None yet", "lenovo.internal", "2, by name"), listOf(emptyList(), others.take(1), others).map(FirstLogic::others))
        assertTrue("Sign in" in FirstLogic.howToUse(emptyList(), direct = true))
        // The owner chose no ending yet: there are addresses, and no name is made up.
        val plain = PhoneLogic.parseLinks(JSONObject("""{"names":[{"name":"","address":"10.8.0.2","device":"Lenovo"}]}""")).others.orEmpty()
        assertEquals("1, by address", FirstLogic.others(plain))
        assertEquals("10.8.0.2", FirstLogic.toUse(plain.single(), direct = false))
        assertTrue("chooses" in FirstLogic.howToUse(plain, direct = false))
    }

    @Test
    fun `server names are bounded and control characters are removed`() {
        val longName = "n".repeat(250)
        val answer = JSONObject(
            """{"nodes":[{"name":"$longName","exit":true,"alive":true,"lost":0,"devices":["d\u0000one"]}],
              "exits":{},"fallback":[],"home":[],"dns":{},"devices":[{"name":"d\u0000one","full":true}]}""",
        )
        val snap = PhoneLogic.parseLinks(answer)
        assertTrue(snap.exitNodes.single().name.length <= 101)
        assertFalse(snap.exitNodes.single().name.contains('\u0000'))
        assertEquals("d one", snap.devices.single().name)
    }

    @Test
    fun `device itself cannot be chosen or mapped as an exit`() {
        val snap = LinksSnapshot(
            listOf(ExitNode("pixel", true, 0, listOf("pixel"))),
            mapOf("pixel" to "pixel"),
            emptySet(),
            emptySet(),
            emptyMap(),
            listOf(ExitDevice("pixel", true)),
        )
        assertEquals("", PhoneLogic.exitRoute(snap, "pixel").node)
        assertFalse(PhoneLogic.exitOptions(snap, "pixel").any { it.node == "pixel" })
        assertEquals("", PhoneLogic.exitOptions(snap, "pixel").first().node)
    }

    @Test
    fun `gone exit stays visible but cannot look reachable`() {
        val snap = LinksSnapshot(
            listOf(ExitNode("old-node", false, 0, emptyList())),
            mapOf("pixel" to "gone-node"),
            emptySet(),
            emptySet(),
            emptyMap(),
            listOf(ExitDevice("pixel", true)),
        )
        val route = PhoneLogic.exitRoute(snap, "pixel")
        assertTrue(route.bad)
        val gone = PhoneLogic.exitOptions(snap, "pixel").single { it.node == "gone-node" }
        assertTrue(gone.lost)
        assertFalse(gone.reachable)
    }

    @Test
    fun `config summary rejects impossible mtu and keepalive sizes`() {
        val summary = PhoneLogic.parseConfigSummary(
            """
            [Interface]
            MTU = -1
            Address = 10.8.0.2/32
            [Peer]
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 999999
            """.trimIndent(),
        )
        assertEquals(null, summary.mtu)
        assertEquals(null, summary.keepalive)
        assertTrue(summary.hasIpv4Default)
    }

    @Test
    fun `all of the internet is known in any pieces`() {
        // As the WireGuard app writes it for "exclude private IPs".
        val noHome = ("0.0.0.0/5 8.0.0.0/7 11.0.0.0/8 12.0.0.0/6 16.0.0.0/4 32.0.0.0/3 64.0.0.0/2 128.0.0.0/3 160.0.0.0/5 168.0.0.0/6 172.0.0.0/12 " +
            "172.32.0.0/11 172.64.0.0/10 172.128.0.0/9 173.0.0.0/8 174.0.0.0/7 176.0.0.0/4 192.0.0.0/9 192.128.0.0/11 192.160.0.0/13 192.169.0.0/16 " +
            "192.170.0.0/15 192.172.0.0/14 192.176.0.0/12 192.192.0.0/10 193.0.0.0/8 194.0.0.0/7 196.0.0.0/6 200.0.0.0/5 208.0.0.0/4").split(' ')
        assertTrue(PhoneLogic.everything(noHome + "::/0"))
        assertTrue(PhoneLogic.everything(listOf("128.0.0.0/1", "0.0.0.0/1")))
        for (hole in listOf("192.169.0.0/16", "8.0.0.0/7", "208.0.0.0/4")) assertFalse(hole, PhoneLogic.everything(noHome - hole))
        for (not in listOf(emptyList(), listOf("::/0"), listOf("10.8.0.0/24"), listOf("0.0.0.0/33"), listOf("1.2.3/0"))) assertFalse(PhoneLogic.everything(not))
        // The server's own address can be left out as well.
        fun traffic(server: String) = PhoneLogic.parseConfigSummary(
            "[Interface]\n[Peer]\nEndpoint = $server:51820\nAllowedIPs = ${(noHome - "8.0.0.0/7").joinToString()}, 9.0.0.0/8, 8.128.0.0/9, 8.64.0.0/10, " +
                "8.32.0.0/11, 8.16.0.0/12, 8.8.0.0/13, 8.4.0.0/14, 8.2.0.0/15, 8.1.0.0/16, 8.0.128.0/17, 8.0.64.0/18, 8.0.32.0/19, 8.0.16.0/20, 8.0.8.0/21, " +
                "8.0.4.0/22, 8.0.2.0/23, 8.0.1.0/24, 8.0.0.128/25, 8.0.0.64/26, 8.0.0.32/27, 8.0.0.16/28, 8.0.0.8/29, 8.0.0.4/30, 8.0.0.2/31, 8.0.0.1/32\n",
        ).traffic
        assertEquals(TrafficMode.FULL, traffic("8.0.0.0"))
        assertEquals(TrafficMode.SPLIT, traffic("9.0.0.1"))
    }

    @Test
    fun `import name handles strange and overlong fallback values`() {
        assertEquals("phone", PhoneLogic.validateImportName("server.conf"))
        assertEquals("phone", PhoneLogic.validateImportName("12345.conf"))
        assertEquals("pixel-9", PhoneLogic.validateImportName("Pixel 9.conf"))
        assertEquals("phone", PhoneLogic.validateImportName("server.conf", "!!!!!!!!!!!!!!!!"))
        assertTrue(PhoneLogic.validateImportName("very-long-device-name-for-testing.conf").length <= 15)
    }

    @Test
    fun `set exit answer ignores wrong and overlong names`() {
        val answer = PhoneLogic.parseSetExitResult(
            JSONObject("""{"device":{"bad":true},"node":["wrong"],"new_config":"yes"}"""),
        )
        assertEquals("", answer.device)
        assertEquals("", answer.node)
        assertFalse(answer.newConfig)
    }

    @Test
    fun `byte and duration formatters stay finite for extreme sizes`() {
        assertEquals("0 B", PhoneLogic.formatBytes(-1))
        assertEquals("just now", PhoneLogic.formatDuration(-1))
        assertTrue(PhoneLogic.formatBytes(Long.MAX_VALUE).endsWith(" GB"))
        assertTrue(PhoneLogic.formatDuration(Long.MAX_VALUE).contains("d"))
        assertEquals("Never", PhoneLogic.formatAgo(0, Long.MAX_VALUE))
    }

    @Test
    fun keepsAndroidAutoOutsideOnlyWhereThatIsPossible() {
        val key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
        val plain = "[Interface]\nPrivateKey = $key\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = $key\nAllowedIPs = 0.0.0.0/0\n"
        val ready = Vpn.parse(CarRule.outside(plain)).`interface`
        assertEquals(setOf(CarRule.PACKAGE), ready.excludedApplications)
        // Apps left out already stay out.
        val more = Vpn.parse(CarRule.outside(plain.replace("[Peer]", "ExcludedApplications = a.b, ${CarRule.PACKAGE}\n[Peer]"))).`interface`
        assertEquals(setOf(CarRule.PACKAGE, "a.b"), more.excludedApplications)
        // Only the named apps are inside: WireGuard refuses both lists together.
        val own = plain.replace("[Peer]", "includedapplications = a.b\n[Peer]")
        assertEquals(own, CarRule.outside(own))
        assertEquals(setOf("a.b"), Vpn.parse(CarRule.outside(own)).`interface`.includedApplications)
        assertEquals("no settings", CarRule.outside("no settings"))
    }

    @Test
    fun saysOnTheFirstPageWhatIsTrue() {
        val off = PhoneVpn(client = "pixel", traffic = TrafficMode.FULL, dnsServers = listOf("10.8.0.1"))
        val on = off.copy(on = true, answered = true, connectedSinceMs = 1_000L, lastHandshakeMs = 1_000L)
        val now = 1_000L + 134 * 60_000L
        assertEquals("Not connected", FirstLogic.words(off, now).title)
        assertEquals("Tap to connect", FirstLogic.words(off, now).tap)
        assertEquals(FirstWords("Connected", "for 2 hours 14 minutes", "Tap to disconnect", Tone.OK), FirstLogic.words(on, now))
        assertEquals("", FirstLogic.words(off.copy(busy = true), now).tap)
        assertEquals("Connecting…", FirstLogic.words(on.copy(answered = false, lastHandshakeMs = 0L), now).title)
        assertEquals(Tone.BAD, FirstLogic.words(off.copy(error = "No."), now).tone)
        assertEquals("Not set up", FirstLogic.words(PhoneVpn(), now).title)
        assertEquals("1 day 1 hour", FirstLogic.long(1505L))

        assertEquals("office", FirstLogic.goingOut("office", TrafficMode.FULL))
        assertEquals("Your server", FirstLogic.goingOut("", TrafficMode.FULL))
        assertEquals("The network you are on", FirstLogic.goingOut("", TrafficMode.SPLIT))
        assertEquals("Not known yet", FirstLogic.goingOut(null, TrafficMode.FULL))
        assertEquals("This network's address", FirstLogic.seen(off, "", emptyMap(), "9.9.9.9"))
        assertEquals("9.9.9.9", FirstLogic.seen(on, "", emptyMap(), "9.9.9.9"))
        assertEquals("8.8.4.4", FirstLogic.seen(on, "office", mapOf("office" to "8.8.4.4"), "9.9.9.9"))
        assertEquals("The address of office", FirstLogic.seen(on, "office", emptyMap(), "9.9.9.9"))

        // While nothing goes out it says what it waits for, never that it is connected, and after a while why.
        val held = off.copy(on = true, exit = "", held = true, connectedSinceMs = 1_000L)
        val soon = 3_000L
        assertTrue("Contacting your server" in FirstLogic.words(held, soon).line)
        assertTrue("Nothing goes out until then" in FirstLogic.words(held.copy(lastHandshakeMs = 1L), soon).line)
        assertTrue("does not answer" in FirstLogic.words(held, now).line)
        val chosen = held.copy(exit = "PIA-Belgium", trouble = "PIA is away.", lastHandshakeMs = 1L)
        assertEquals(FirstWords("Connecting to PIA-Belgium…", "Nothing goes out until it is there.", "Tap to disconnect", Tone.WARN), FirstLogic.words(chosen, soon))
        assertTrue(FirstLogic.words(chosen, now).line.startsWith("PIA is away. Nothing goes out"))
        assertTrue("It does not answer" in FirstLogic.words(chosen.copy(held = false, trouble = ""), now).line)
        assertEquals(listOf(false, true, false), listOf(ParityLogic.waitsLong(chosen, soon), ParityLogic.waitsLong(chosen, now), ParityLogic.waitsLong(on, now)))
        assertEquals("On hold", ParityLogic.internet(chosen, "PIA-Belgium", true).value)
        assertEquals("Not known yet", FirstLogic.seen(chosen, "PIA-Belgium", emptyMap(), "9.9.9.9"))
        assertEquals(WidgetVpnStatus.CONNECTING, WidgetLogic.describe(chosen, "PIA-Belgium", false, now).status)

        assertEquals(500L, FirstLogic.speed(1_000L, 2_000L, 2_000L))
        assertNull(FirstLogic.speed(2_000L, 1_000L, 2_000L))
        assertNull(FirstLogic.speed(0L, 1_000L, 0L))
        assertEquals("1.0 Mbit/s down, 8 kbit/s up", FirstLogic.speedText(125_000L, 1_000L))

        val links = LinksSnapshot(emptyList(), mapOf("pixel" to "office", "tablet" to "office"), setOf("tablet"), emptySet(), emptyMap(), emptyList())
        assertTrue("blocked" in FirstLogic.whenLost(links, "pixel"))
        assertTrue("through your server" in FirstLogic.whenLost(links, "tablet"))
        assertEquals("", FirstLogic.whenLost(links, "laptop"))
    }
}
