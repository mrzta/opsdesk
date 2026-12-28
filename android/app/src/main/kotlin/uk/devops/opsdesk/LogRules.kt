package uk.devops.opsdesk

import java.io.File
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** What the app's log may hold. No Android here, so that it can be tested. */
object LogRules {
    const val MAX_FILE = 64 * 1024
    const val MAX_TEXT = 2000

    private val TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
    private val ADDRESS = Regex("""\b[a-z][a-z0-9+.-]*://\S+""", RegexOption.IGNORE_CASE)
    private val FILE = Regex("""(?<![\w.])/(?:data|storage|sdcard|mnt|system|apex|proc)/\S+""")
    private val KEY = Regex("""[A-Za-z0-9+/]{42,}=""")

    /** The callers write no secrets; this is for what Android or Java put into a message. */
    fun clean(text: String): String = text.take(MAX_TEXT * 4)
        .replace(ADDRESS, "(address)").replace(FILE, "(file)").replace(KEY, "(key)").take(MAX_TEXT)

    fun line(atMs: Long, level: String, part: String, text: String): String =
        "${TIME.format(Instant.ofEpochMilli(atMs).atZone(ZoneId.systemDefault()))} $level $part: ${clean(text)}"

    /** The kinds of fault and where they happened. Not their messages: those can hold addresses and file names. */
    fun crash(e: Throwable): String {
        val seen = mutableListOf<Throwable>()
        var next: Throwable? = e
        while (next != null && next !in seen && seen.size < 4) {
            seen += next
            next = next.cause
        }
        return seen.joinToString("\ncaused by ") { t ->
            (listOf(t.javaClass.name) + t.stackTrace.take(8).map { "  at $it" }).joinToString("\n")
        }.take(MAX_TEXT)
    }

    /** Android's own reason for the end of the app: level, part and words. The numbers are ApplicationExitInfo's. */
    fun ended(reason: Int, status: Int): Triple<String, String, String> {
        val (level, words) = when (reason) {
            1 -> "info" to "it closed itself"
            2 -> "warn" to "stopped by signal $status"
            3 -> "warn" to "the phone was low on memory"
            4 -> "error" to "it crashed"
            5 -> "error" to "it crashed in native code"
            6 -> "error" to "it did not respond"
            7 -> "error" to "it could not start"
            8 -> "info" to "a permission changed"
            9 -> "warn" to "it used too much battery or memory"
            10 -> "info" to "closed by the user"
            11 -> "info" to "the phone's user was stopped"
            12 -> "warn" to "something it depends on stopped"
            14 -> "warn" to "Android froze it"
            15 -> "info" to "the app was switched off or changed"
            16 -> "info" to "the app was updated"
            else -> "info" to "no reason given ($reason)"
        }
        return Triple(level, if (level == "error") "crash" else "app", "Android ended the app: $words")
    }
}

/** The log: its newest lines in one file, and those of before in another. */
class LogFile(private val dir: File, private val max: Int = LogRules.MAX_FILE) {
    private val now = File(dir, "log.txt")
    private val before = File(dir, "log.old.txt")

    @Synchronized
    fun add(line: String) {
        dir.mkdirs()
        if (now.length() > max) now.renameTo(before)
        now.appendText(line + "\n")
    }

    @Synchronized
    fun last(): String = listOf(before, now).filter(File::exists).joinToString("") { it.readText() }.takeLast(max)

    @Synchronized
    fun clear() {
        before.delete()
        now.delete()
    }
}
