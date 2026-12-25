package uk.devops.opsdesk

import java.io.File
import java.io.IOException
import org.json.JSONException
import org.json.JSONObject

/** What the app's log may hold and when it goes to the server. No Android here, so that it can be tested. */
object LogRules {
    const val MAX_FILE = 1024 * 1024
    const val MAX_TEXT = 2000
    const val MAX_LINES = 200
    const val MAX_CALL = 240_000 // the server takes 256 KB, with what is around the lines
    const val MINUTE = 60_000L
    const val FIRST_MS = 10_000L
    const val ERROR_MS = 2_000L
    const val MOST_MS = 15 * MINUTE

    /** A server without a log yet: asked again much later. */
    const val NO_LOG_MS = 6 * 60 * MINUTE

    private val ADDRESS = Regex("""\b[a-z][a-z0-9+.-]*://\S+""", RegexOption.IGNORE_CASE)
    private val FILE = Regex("""(?<![\w.])/(?:data|storage|sdcard|mnt|system|apex|proc)/\S+""")
    private val KEY = Regex("""[A-Za-z0-9+/]{42,}=""")

    /** The callers write no secrets; this is for what Android or Java put into a message. */
    fun clean(text: String): String = text.take(MAX_TEXT * 4)
        .replace(ADDRESS, "(address)").replace(FILE, "(file)").replace(KEY, "(key)").take(MAX_TEXT)

    fun line(ref: String, atMs: Long, level: String, part: String, text: String): String = JSONObject()
        .put("ref", ref).put("at", atMs / 1000.0).put("level", level).put("part", part).put("text", clean(text)).toString()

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

    fun backOff(fails: Int): Long = (MINUTE shl (fails - 1).coerceIn(0, 10)).coerceAtMost(MOST_MS)

    /**
     * When to send next. Once a minute; an error goes out at once, but not more than one such call a minute either.
     * After a failed call only the growing pause counts. [last] and [lastEarly] are 0 before the first one.
     */
    fun due(now: Long, last: Long, lastEarly: Long, fails: Int, error: Boolean): Long = when {
        fails > 0 -> last + backOff(fails)
        error && (lastEarly == 0L || now - lastEarly >= MINUTE) -> now
        last == 0L -> now
        else -> last + MINUTE
    }
}

/** The lines that still have to go to the server, oldest first, each one as the server takes it. */
class LogFile(private val file: File, private val max: Int = LogRules.MAX_FILE) {
    init {
        file.parentFile?.mkdirs()
        // The app can have been ended halfway a line.
        if (file.length() > 0) write(lines())
    }

    private fun lines(): List<String> = if (file.exists()) file.readLines().filter { ref(it) != null } else emptyList()

    @Synchronized
    fun add(line: String) {
        file.appendText(line + "\n")
        if (file.length() <= max) return
        // Some room at once, or every next line would write the whole file again.
        var size = 0
        write(lines().takeLastWhile { size += it.toByteArray().size + 1; size <= max / 10 * 9 })
    }

    @Synchronized
    fun first(): List<String> {
        var size = 0
        return lines().take(LogRules.MAX_LINES).takeWhile { size += it.toByteArray().size + 1; size <= LogRules.MAX_CALL }
    }

    @Synchronized
    fun empty(): Boolean = file.length() == 0L

    /** The server has these. */
    @Synchronized
    fun remove(sent: List<String>) {
        val refs = sent.mapNotNull(::ref).toSet()
        write(lines().filter { ref(it) !in refs })
    }

    @Synchronized
    fun clear() {
        file.delete()
    }

    private fun write(lines: List<String>) {
        val next = File(file.path + ".new")
        next.writeText(lines.joinToString("") { it + "\n" })
        if (!next.renameTo(file)) throw IOException("The log could not be written.")
    }

    private fun ref(line: String): String? = try {
        JSONObject(line).getString("ref")
    } catch (_: JSONException) {
        null
    }
}
