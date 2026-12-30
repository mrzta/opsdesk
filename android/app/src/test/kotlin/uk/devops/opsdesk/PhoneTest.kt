package uk.devops.opsdesk

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PhoneTest {
    private val sampleLinks = JSONObject(
        """
        {
          "nodes": [
            {"name": "home-uk", "exit": true, "alive": true, "lost": 0, "devices": ["pixel"]},
            {"name": "office", "exit": true, "alive": false, "lost": 120, "devices": ["tablet"]},
            {"name": "backup", "exit": true, "alive": false, "lost": 0, "devices": []},
            {"name": "lan-only", "exit": false, "alive": true, "lost": 0, "devices": []}
          ],
          "exits": {"pixel": "home-uk", "tablet": "office", "laptop": "office"},
          "fallback": ["laptop"],
          "home": ["laptop"],
          "dns": {
            "pixel": {"ok": true, "text": "DNS leaves through home-uk too"},
            "tablet": {"ok": false, "text": "Ignored while lost"}
          },
          "devices": [
            {"name": "pixel", "full": true},
            {"name": "tablet", "full": true},
            {"name": "laptop", "full": true},
            {"name": "split-phone", "full": false}
          ]
        }
        """.trimIndent(),
    )

    @Test
    fun `a server that was typed is this phone's own, or another one`() {
        val settings = "[Interface]\nDNS = 10.8.0.1\n[Peer]\nEndpoint = vpn.example.com:51820\n"
        val names = mapOf("vpn.example.com" to listOf("192.0.2.1"), "192.0.2.1" to listOf("192.0.2.1"), "new.example.com" to listOf("192.0.2.2"))
        for ((page, same) in mapOf(
            "https://vpn.example.com:8090" to true, "https://192.0.2.1:8090" to true, "https://10.8.0.1:8090" to true,
            "https://unknown.example.com:8090" to true, "https://new.example.com:8090" to false,
        )) {
            assertEquals(page, same, PhoneLogic.sameServer(settings, page) { names[it].orEmpty() })
        }
    }

    @Test
    fun `the VPN from before comes back without looking up a name`() {
        val names = mapOf("vpn.example.com" to listOf("2001:db8::7", "192.0.2.7"), "six.example.com" to listOf("2001:db8::6"))
        fun fixed(end: String) = PhoneLogic.fixed("[Interface]\nDNS = 10.8.0.1\n[Peer]\nendpoint=$end\nAllowedIPs = 0.0.0.0/0", { names[it].orEmpty() })?.lines()?.get(3)
        for ((end, want) in mapOf(
            "vpn.example.com:51820 # home" to "Endpoint = 192.0.2.7:51820", "six.example.com:51820" to "Endpoint = [2001:db8::6]:51820",
            "192.0.2.1:51820" to "endpoint=192.0.2.1:51820", "[2001:db8::1]:51820" to "endpoint=[2001:db8::1]:51820", "gone.example.com:51820" to null,
        )) {
            assertEquals(end, want, fixed(end))
        }
    }

    @Test
    fun `a server that dies is noticed, one that is only quiet is not`() {
        fun first(sends: (Int) -> Pair<Long, Long>): Int {
            val flow = Flow()
            return (0..600 step 2).firstOrNull { s -> sends(s).let { (rx, tx) -> flow.dead(1_000_000L + s * 1000L, rx, tx) } } ?: 0
        }
        assertEquals(22, first { 5000L to 1000L + it * 100L })
        assertEquals(0, first { 5000L + it / 10 * 32L to 1000L + it * 5000L })
        assertEquals(0, first { 5000L to 1000L })
        assertEquals(0, first { 5000L + it / 120 * 92L to 1000L + it / 25 * 32L })
    }

    @Test
    fun parsesLinksAndFiltersNonExitNodes() {
        val snap = PhoneLogic.parseLinks(sampleLinks)
        assertEquals(listOf("home-uk", "office", "backup"), snap.exitNodes.map { it.name })
        assertEquals("home-uk", snap.exits["pixel"])
        assertTrue("laptop" in snap.home)
        assertTrue("laptop" in snap.fallback)
        assertEquals(true, snap.device("pixel")?.full)
        assertEquals(false, snap.device("split-phone")?.full)
    }

    @Test
    fun parsesSetExitResult() {
        val r = PhoneLogic.parseSetExitResult(JSONObject("""{"device":"pixel","node":"home-uk","new_config":true}"""))
        assertEquals("pixel", r.device)
        assertEquals("home-uk", r.node)
        assertTrue(r.newConfig)

        val r2 = PhoneLogic.parseSetExitResult(JSONObject("""{"device":"pixel","node":"","new_config":false}"""))
        assertEquals("", r2.node)
        assertFalse(r2.newConfig)
    }

    @Test
    fun exitRouteHandlesReachableLostFallbackAndSplit() {
        val snap = PhoneLogic.parseLinks(sampleLinks)

        val pixel = PhoneLogic.exitRoute(snap, "pixel")
        assertFalse(pixel.bad)
        assertEquals("home-uk", pixel.summaryTitle)
        assertEquals("Out through home-uk", pixel.statusText)
        assertEquals("DNS leaves through home-uk too", pixel.dns?.text)
        assertTrue(pixel.canChoose)

        val tablet = PhoneLogic.exitRoute(snap, "tablet")
        assertTrue(tablet.bad)
        assertEquals("office is not answering, so its internet is blocked", tablet.statusText)
        assertNull(tablet.dns)

        val laptop = PhoneLogic.exitRoute(snap, "laptop")
        assertFalse(laptop.bad)
        assertEquals("Out through this server until office answers again", laptop.statusText)

        val split = PhoneLogic.exitRoute(snap, "split-phone")
        assertFalse(split.bad)
        assertEquals("this server", split.summaryTitle)
        assertEquals("Straight out from the device; only VPN traffic comes here", split.statusText)

        val unknown = PhoneLogic.exitRoute(snap, "imported-phone")
        assertFalse(unknown.canChoose)
        assertEquals("This device can't choose an exit node on this server.", unknown.cantChooseReason)
    }

    @Test
    fun exitOptionsPutThisServerFirstAndKeepGoneCurrent() {
        val snap = PhoneLogic.parseLinks(sampleLinks)
        val options = PhoneLogic.exitOptions(snap, "pixel")
        assertEquals("", options.first().node)
        assertEquals("This server", options.first().label)
        assertFalse(options.first().current)
        assertEquals(listOf("", "home-uk", "backup", "office"), options.map { it.node })
        assertTrue(options.first { it.node == "home-uk" }.current)
        assertEquals("Answering", options.first { it.node == "home-uk" }.meta)
        assertEquals("Connecting", options.first { it.node == "backup" }.meta)
        assertEquals("Not answering", options.first { it.node == "office" }.meta)

        val withGone = snap.copy(exits = mapOf("pixel" to "old-node"))
        val goneOpts = PhoneLogic.exitOptions(withGone, "pixel")
        val gone = goneOpts.first { it.node == "old-node" }
        assertTrue(gone.current)
        assertTrue(gone.lost)
        assertEquals("old-node (gone)", gone.label)
    }

    @Test
    fun decidesWhenAllTrafficWarningAndReloadAreNeeded() {
        val snap = PhoneLogic.parseLinks(sampleLinks)
        assertTrue(PhoneLogic.needsAllTrafficConfirm(snap, "split-phone", "home-uk", TrafficMode.SPLIT))
        assertFalse(PhoneLogic.needsAllTrafficConfirm(snap, "split-phone", "", TrafficMode.SPLIT))
        assertFalse(PhoneLogic.needsAllTrafficConfirm(snap, "pixel", "home-uk", TrafficMode.FULL))
        assertTrue(PhoneLogic.needsAllTrafficConfirm(snap, "pixel", "home-uk", TrafficMode.SPLIT))

        assertTrue(PhoneLogic.shouldReloadSettings(freshConfig = true, serverDeviceFull = false, localTraffic = TrafficMode.SPLIT))
        assertTrue(PhoneLogic.shouldReloadSettings(freshConfig = false, serverDeviceFull = true, localTraffic = TrafficMode.SPLIT))
        assertFalse(PhoneLogic.shouldReloadSettings(freshConfig = false, serverDeviceFull = true, localTraffic = TrafficMode.FULL))
        assertFalse(PhoneLogic.shouldReloadSettings(freshConfig = false, serverDeviceFull = false, localTraffic = TrafficMode.SPLIT))
    }

    @Test
    fun parsesConfigSummaryWithoutKeys() {
        val full = """
            [Interface]
            PrivateKey = SECRET
            Address = 10.8.0.5/32, fd00::5/128
            DNS = 10.8.0.1, 1.1.1.1
            MTU = 1420

            [Peer]
            PublicKey = PUB
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
        """.trimIndent()
        val s = PhoneLogic.parseConfigSummary(full)
        assertEquals(TrafficMode.FULL, s.traffic)
        assertEquals(listOf("10.8.0.1", "1.1.1.1"), s.dnsServers)
        assertTrue(s.hasIpv4Default)
        assertTrue(s.hasIpv6Default)
        assertTrue(s.hasIpv6Address)
        assertEquals(1420, s.mtu)
        assertEquals(25, s.keepalive)
        assertEquals(1, s.peerCount)

        val split = """
            [Interface]
            PrivateKey = SECRET
            Address = 10.8.0.6/32
            DNS = 10.8.0.1
            [Peer]
            PublicKey = PUB
            AllowedIPs = 10.8.0.0/24, 192.168.1.0/24
        """.trimIndent()
        val sp = PhoneLogic.parseConfigSummary(split)
        assertEquals(TrafficMode.SPLIT, sp.traffic)
        assertFalse(sp.hasIpv4Default)
        assertFalse(sp.hasIpv6Default)
    }

    @Test
    fun evaluatesLeaksHonestly() {
        val fullCfg = ConfigSummary(TrafficMode.FULL, listOf("10.8.0.1"), listOf("0.0.0.0/0", "::/0"), true, true, true, null, null, 1)
        val off = PhoneLogic.evaluateLeaks(false, fullCfg, emptyList(), false, false, false, false, false, 1000L)
        assertEquals("VPN is off", off.title)
        assertEquals(Tone.IDLE, off.tone)

        val clean = PhoneLogic.evaluateLeaks(true, fullCfg, listOf("10.8.0.1"), true, true, true, false, false, 1000L)
        assertEquals(Tone.OK, clean.tone)
        assertEquals("Inside the VPN", clean.ipv6Value)

        val ipv6Leak = PhoneLogic.evaluateLeaks(true, fullCfg, listOf("10.8.0.1"), false, true, false, true, true, 1000L)
        assertEquals(Tone.BAD, ipv6Leak.tone)
        assertEquals("Outside the VPN", ipv6Leak.ipv6Value)

        val badDns = PhoneLogic.evaluateLeaks(true, fullCfg, listOf("8.8.8.8"), false, true, true, false, false, 1000L)
        assertEquals(Tone.BAD, badDns.tone)
        assertTrue(badDns.line.contains("8.8.8.8"))

        val splitCfg = fullCfg.copy(traffic = TrafficMode.SPLIT, hasIpv4Default = false, hasIpv6Default = false)
        val split = PhoneLogic.evaluateLeaks(true, splitCfg, listOf("10.8.0.1"), false, false, false, true, true, 1000L)
        assertEquals(Tone.OK, split.tone)
        assertEquals("Split tunnel active", split.title)
    }

    @Test
    fun formatsBytesDurationsAndAgo() {
        assertEquals("512 B", PhoneLogic.formatBytes(512))
        assertEquals("2 kB", PhoneLogic.formatBytes(2048))
        assertEquals("1.5 MB", PhoneLogic.formatBytes(1_572_864))
        assertEquals("2.0 GB", PhoneLogic.formatBytes(2L shl 30))
        assertEquals("just now", PhoneLogic.formatDuration(20))
        assertEquals("5 min", PhoneLogic.formatDuration(300))
        assertEquals("2 h 15 min", PhoneLogic.formatDuration(2 * 3600 + 15 * 60))
        assertEquals("3 d 1 h", PhoneLogic.formatDuration(3 * 86_400 + 3600))
        assertEquals("Never", PhoneLogic.formatAgo(0, 10_000))
        assertEquals("2 min ago", PhoneLogic.formatAgo(0 + 1000, 121_000))
    }
}
