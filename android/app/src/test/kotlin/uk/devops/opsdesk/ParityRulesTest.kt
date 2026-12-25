package uk.devops.opsdesk

import java.time.ZoneId
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ParityRulesTest {
    @Test
    fun `status ignores wrong shapes and caps huge alert times`() {
        val answer = JSONObject(
            """{"version":"x","server_name":"a\u0000b","health":{"state":["down"]},
              "alerts":[null,{"id":17,"severity":"critical","title":[],"subject":{},"since":9223372036854775807,"url":[]}],
              "devices":[null,{"id":[],"name":17,"online":"yes","tone":[],"label":{} }],
              "exits":{"nodes":[{"name":17,"lost":"90"},{"name":"oslo","lost":90}]},
              "missing":{} }""",
        )
        val status = ParityLogic.status(answer)
        assertEquals("ab", status.name)
        assertEquals("Alert", status.alerts.single().title)
        assertEquals("unknown", status.devices.single().name)
        assertEquals(setOf("oslo"), status.lostExits)
        assertTrue(status.alerts.single().sinceMs > 0)
        assertTrue(status.alerts.single().sinceMs <= Long.MAX_VALUE)
    }

    @Test
    fun `status cleans very long names subjects and ids`() {
        val long = "x".repeat(300)
        val answer = JSONObject(
            """{"alerts":[{"id":"$long","title":"$long","subject":"one\u0000two","since":1,"url":"/app"}],
              "devices":[{"id":"$long","name":"$long","online":true,"tone":"ok","label":"$long"}],
              "missing":["$long"]}""",
        )
        val status = ParityLogic.status(answer)
        assertTrue(status.alerts.single().id.length <= 200)
        assertTrue(status.alerts.single().title.length <= 101)
        assertTrue(status.devices.single().name.length <= 100)
        assertTrue(status.devices.single().id.length <= 200)
        assertEquals("onetwo", status.alerts.single().subject)
    }

    @Test
    fun `missing arrays with wrong entries become no false names`() {
        val status = ParityLogic.status(
            JSONObject("""{"missing":["alerts",17,null,{"bad":true}],"devices":[],"alerts":[]}"""),
        )
        assertEquals(setOf("alerts"), status.missing)
    }

    @Test
    fun `DST spring tomorrow muting is still 8 in local time`() {
        val zone = ZoneId.of("Europe/London")
        val before = 1774652400000L // 27 March 2026, 23:00 Europe/London
        val until = ParityLogic.muteUntil(before, true, zone)
        assertEquals("08:00", ParityLogic.clock(until, zone))
    }

    @Test
    fun `DST autumn tomorrow muting is still 8 in local time`() {
        val zone = ZoneId.of("Europe/London")
        val before = 1792882800000L // 24 October 2026, 23:00 UTC
        val until = ParityLogic.muteUntil(before, true, zone)
        assertEquals("08:00", ParityLogic.clock(until, zone))
    }

    @Test
    fun `muted rejects absurd dates`() {
        assertFalse(ParityLogic.muted(Long.MAX_VALUE, 0))
        assertEquals(Long.MAX_VALUE, ParityLogic.muteUntil(Long.MAX_VALUE, false, ZoneId.of("Europe/London")))
    }

    @Test
    fun `recent alert storage ignores bad rows and keeps bounded rows`() {
        val bad = ParityLogic.read("""[null,{"title":[],"place":3,"at":"bad"},{"title":"Disk","place":"https://evil","at":9223372036854775807}]""")
        assertEquals(1, bad.size)
        assertEquals("Disk", bad.single().title)
        assertEquals("#/", bad.single().place)

        val base = OpenAlert("a", "Disk", "", 0, "#/", true)
        var recent = emptyList<RecentAlert>()
        repeat(12) { recent = ParityLogic.remember(recent, listOf(base), it.toLong()) }
        assertEquals(ParityLogic.MAX_RECENT, recent.size)
        assertEquals(recent, ParityLogic.read(ParityLogic.write(recent)))
    }

    @Test
    fun `clock and tomorrow mute remain stable across one hour DST changes`() {
        val zone = ZoneId.of("Europe/London")
        val night = 1792191600000L // 16 October 2026, 23:00 UTC
        val until = ParityLogic.muteUntil(night, true, zone)
        assertTrue(until > night)
        assertTrue(ParityLogic.muted(until, night))
        assertFalse(ParityLogic.muted(night + 49 * 3600_000L, night))
    }
}
