package uk.devops.opsdesk

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The app's own log: what may be in it, and what stays when it is full. */
class LogTest {
    @get:Rule val dir = TemporaryFolder()

    @Test fun aLineSaysWhenAndWhat() {
        val line = LogRules.line(1_798_148_215_200, "info", "vpn", "VPN on")
        assertTrue(line, Regex("""20\d\d-\d\d-\d\d \d\d:\d\d:\d\d info vpn: VPN on""").matches(line))
    }

    @Test fun addressesFilesAndKeysStayOut() {
        val key = "A".repeat(43) + "="
        val said = LogRules.clean("open https://bank.example/x?y failed, /data/user/0/app/cache/my.pdf and $key")
        assertEquals("open (address) failed, (file) and (key)", said)
        assertEquals("Version 3.2.70 started 1/2", LogRules.clean("Version 3.2.70 started 1/2"))

        val crash = LogRules.crash(IllegalStateException("secret one", RuntimeException("secret two")))
        assertFalse(crash.contains("secret"))
        assertTrue(crash.startsWith("java.lang.IllegalStateException\n  at uk.devops.opsdesk.LogTest"))
        assertTrue(crash.contains("caused by java.lang.RuntimeException"))
        val round = RuntimeException("a")
        round.initCause(RuntimeException("b", round))
        assertTrue(LogRules.crash(round).length <= LogRules.MAX_TEXT) // and it ends
    }

    @Test fun theNewestLinesStay() {
        val log = LogFile(dir.root.resolve("log"), max = 1000)
        assertEquals("", log.last())
        (1..500).forEach { log.add("line $it") }
        val kept = log.last().trim().lines()
        assertTrue("${kept.size}", kept.size in 80..120)
        assertEquals((501 - kept.size + 1..500).map { "line $it" }, kept.drop(1)) // the first one may be cut
        log.clear()
        assertEquals("", log.last())
    }

    @Test fun androidsReasons() {
        assertEquals(Triple("error", "crash", "Android ended the app: it did not respond"), LogRules.ended(6, 0))
        assertEquals("app", LogRules.ended(3, 0).second)
        assertEquals("info", LogRules.ended(99, 0).first)
    }
}
