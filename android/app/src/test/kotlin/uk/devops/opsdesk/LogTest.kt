package uk.devops.opsdesk

import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The app's own log: what may be in it, what stays when it is full, and when it goes to the server. */
class LogTest {
    @get:Rule val dir = TemporaryFolder()

    private fun line(n: Int, text: String = "x") = LogRules.line("a:$n", 1_798_148_215_200, "info", "vpn", text)
    private fun refs(lines: List<String>) = lines.map { JSONObject(it).getString("ref") }

    @Test fun aLineIsWhatTheServerTakes() {
        val line = JSONObject(line(204, "VPN on"))
        assertEquals(setOf("ref", "at", "level", "part", "text"), line.keys().asSequence().toSet())
        assertEquals(1798148215.2, line.getDouble("at"), 0.0001)
        assertEquals(LogRules.MAX_TEXT, JSONObject(line(1, "y".repeat(9000))).getString("text").length)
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

    @Test fun linesStayUntilTheServerHasThem() {
        val file = File(dir.root, "log/lines")
        val log = LogFile(file)
        assertTrue(log.empty())
        (1..250).forEach { log.add(line(it)) }
        val sent = log.first()
        assertEquals(LogRules.MAX_LINES, sent.size)
        assertEquals(sent, log.first())
        log.add(line(251))
        log.remove(sent)
        assertEquals((201..251).map { "a:$it" }, refs(log.first()))

        file.appendText("""{"ref":"a:252","te""") // the app was ended halfway
        val next = LogFile(file)
        next.add(line(253))
        assertEquals("a:253", refs(next.first()).last())
        assertEquals(52, next.first().size)
        next.clear()
        assertTrue(next.empty())
        next.remove(sent)
        assertTrue(next.empty())
    }

    @Test fun aFullLogLosesItsOldestLines() {
        val file = File(dir.root, "lines")
        val log = LogFile(file, 10_000)
        (1..300).forEach { log.add(line(it)) }
        assertTrue(file.length() <= 10_000)
        assertEquals("a:300", refs(log.first()).last())

        val big = LogFile(File(dir.root, "big"))
        (1..200).forEach { big.add(line(it, "é".repeat(2000))) }
        assertTrue(big.first().sumOf { it.toByteArray().size } < 256_000 - 1000)
    }

    @Test fun onceAMinuteErrorsSoonerAndPausesGrow() {
        val m = LogRules.MINUTE
        assertEquals(500, LogRules.due(500, 0, 0, 0, false))
        assertEquals(100 + m, LogRules.due(500, 100, 0, 0, false))
        assertEquals(500, LogRules.due(500, 100, 0, 0, true))
        assertEquals(100 + m, LogRules.due(500, 100, 100, 0, true)) // not every error its own call
        assertEquals(listOf(1, 2, 4, 8, 15, 15), (1..6).map { (LogRules.backOff(it) / m).toInt() })
        assertEquals(LogRules.MOST_MS, LogRules.backOff(1000))
        assertEquals(100 + 4 * m, LogRules.due(500, 100, 0, 3, true)) // an error does not break the pause
    }

    @Test fun androidsReasons() {
        assertEquals(Triple("error", "crash", "Android ended the app: it did not respond"), LogRules.ended(6, 0))
        assertEquals("app", LogRules.ended(3, 0).second)
        assertEquals("info", LogRules.ended(99, 0).first)
    }
}
