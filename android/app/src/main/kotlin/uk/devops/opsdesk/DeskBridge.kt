package uk.devops.opsdesk

import org.json.JSONObject

/** One accepted message from the page. */
sealed interface DeskMessage {
    data class Session(val on: Boolean) : DeskMessage
    data class Offline(val on: Boolean) : DeskMessage

    /** [act]: "state", "check" or "install". */
    data class Update(val act: String) : DeskMessage

    /** [open]: "" for this phone's VPN, "pc" for its settings, "away" to close the page. */
    data class Vpn(val open: String) : DeskMessage
}

/**
 * The small messages between the page and the app. As strict as desktop/internal/desk/bridge/bridge.go:
 * unknown or double fields, wrong types and overlong text are refused.
 */
object DeskBridge {
    private const val MAX_MESSAGE = 4096

    /** The page's own dark colour, --page in frontend/src/style.css: seen before it is drawn (a test compares them). */
    const val PAGE = 0xFF1C1814.toInt()

    /** Null when the message is refused. */
    fun parse(raw: String): DeskMessage? {
        if (raw.isEmpty() || raw.length > MAX_MESSAGE || raw.toByteArray().size > MAX_MESSAGE) return null
        val fields = Flat(raw).read() ?: return null

        fun exactly(vararg names: String) = fields.keys == names.toSet() + "action"
        fun text(name: String, most: Int = MAX_MESSAGE) =
            (fields[name] as? String)?.takeIf { it.codePointCount(0, it.length) <= most }

        fun on() = if (exactly("on")) fields["on"] as? Boolean else null

        return when (fields["action"]) {
            "session" -> on()?.let(DeskMessage::Session)
            "offline" -> on()?.let(DeskMessage::Offline)
            "update" ->
                if (exactly("do")) {
                    text("do")?.takeIf { it == "state" || it == "check" || it == "install" }?.let(DeskMessage::Update)
                } else {
                    null
                }
            "vpn" -> when {
                exactly() -> DeskMessage.Vpn("")
                exactly("open") -> text("open")?.takeIf { it == "pc" || it == "away" }?.let(DeskMessage::Vpn)
                else -> null
            }
            else -> null
        }
    }

    /** What the version row of frontend/src/update.tsx shows. */
    data class Row(val state: String, val next: String = "", val text: String = "")

    /** [said] is what the last press of a button led to: "latest", or a sentence for the person. */
    fun row(update: UpdateState, checking: Boolean, mayInstall: Boolean, said: String): Row {
        val next = update.release?.version.orEmpty()
        return when {
            checking || update.checking -> Row("checking", next)
            update.busy -> Row("getting", next)
            update.error != null -> Row("error", next, update.error)
            next.isNotEmpty() && !mayInstall && said.isNotEmpty() ->
                Row("waiting", next, "Android asks once: allow this app to install apps, then press Update again.")
            next.isNotEmpty() -> Row("ready", next, "Version $next is available.")
            said == "latest" -> Row("latest")
            said.isNotEmpty() -> Row("error", "", said)
            else -> Row("idle")
        }
    }

    /** The one message to the page: the state of the app around it. [client] is the VPN device this phone is. */
    fun host(up: Boolean, section: String, version: String, row: Row, client: String? = null): String = JSONObject()
        .put(
            "host",
            JSONObject().put("vpn", true).put("up", up).put("section", section).put("kind", "phone")
                .put("client", client.orEmpty()),
        )
        .put(
            "update",
            JSONObject().put("version", version).put("state", row.state).put("next", row.next).put("text", row.text),
        )
        .toString()

    /** One flat JSON object with only text and true or false in it. org.json would let far more through. */
    private class Flat(private val raw: String) {
        private var at = 0

        fun read(): Map<String, Any>? {
            val fields = mutableMapOf<String, Any>()
            if (!next('{')) return null
            if (!next('}')) {
                do {
                    space()
                    val name = text() ?: return null
                    if (name in fields || !next(':')) return null
                    space()
                    fields[name] = value() ?: return null
                } while (next(','))
                if (!next('}')) return null
            }
            space()
            return fields.takeIf { at == raw.length }
        }

        private fun space() {
            while (at < raw.length && raw[at] in " \t\r\n") at++
        }

        private fun next(c: Char): Boolean {
            space()
            if (raw.getOrNull(at) != c) return false
            at++
            return true
        }

        private fun value(): Any? = when {
            raw.startsWith("true", at) -> true.also { at += 4 }
            raw.startsWith("false", at) -> false.also { at += 5 }
            else -> text()
        }

        private fun text(): String? {
            if (raw.getOrNull(at) != '"') return null
            at++
            val out = StringBuilder()
            while (true) {
                val c = raw.getOrNull(at++) ?: return null
                when {
                    c == '"' -> return out.toString().takeIf(::whole)
                    c < ' ' -> return null
                    c != '\\' -> out.append(c)
                    else -> out.append(escaped() ?: return null)
                }
            }
        }

        private fun escaped(): Char? = when (val c = raw.getOrNull(at++)) {
            '"', '\\', '/' -> c
            'b' -> '\b'
            'f' -> '\u000c'
            'n' -> '\n'
            'r' -> '\r'
            't' -> '\t'
            'u' -> {
                val digits = raw.drop(at).take(4).map { it.digitToIntOrNull(16) }
                at += 4
                if (digits.size == 4 && null !in digits) digits.fold(0) { n, d -> n * 16 + (d ?: 0) }.toChar() else null
            }
            else -> null
        }

        /** No half characters: they can't be shown or stored. */
        private fun whole(s: String): Boolean {
            var i = 0
            while (i < s.length) {
                if (s[i].isLowSurrogate()) return false
                if (s[i].isHighSurrogate()) {
                    if (s.getOrNull(i + 1)?.isLowSurrogate() != true) return false
                    i++
                }
                i++
            }
            return true
        }
    }
}
