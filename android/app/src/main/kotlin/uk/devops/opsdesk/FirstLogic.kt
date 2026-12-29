package uk.devops.opsdesk

import java.util.Locale

/** What stands under the round button. [tap] says what a tap on it does, "" while it does nothing. */
data class FirstWords(val title: String, val line: String, val tap: String, val tone: Tone)

/** The words of the first page. */
object FirstLogic {
    private const val DIRECT = "Straight from this phone, not through your server. The provider sees this phone's address and the sites you visit"
    private const val SERVER = "It and the company you rent it from can see which sites you visit"

    /** The other devices in a few words. */
    fun others(all: List<OtherDevice>): String = when {
        all.isEmpty() -> "None yet"
        all.first().name.isEmpty() -> "${all.size}, by address"
        else -> all.singleOrNull()?.name ?: "${all.size}, by name"
    }

    /** What other apps on this phone can use. With an exit node of its own the names are asked there, and it does not know these. */
    fun toUse(one: OtherDevice, direct: Boolean): String = if (direct || one.name.isEmpty()) one.address else one.name

    fun howToUse(all: List<OtherDevice>, direct: Boolean): String = when {
        all.isEmpty() -> "Sign in with your name on another phone or PC, and it is here."
        all.first().name.isEmpty() -> "Tap one to copy its address. They have no names yet: the server's owner chooses what names end in on its web page, under Settings."
        direct -> "Tap one to copy its address. While this phone goes straight to an exit node, other apps don't know the names, only the addresses."
        else -> "Tap one to copy its name. Use it wherever an address is asked for. A device answers while it is on and connected."
    }

    fun words(phone: PhoneVpn, nowMs: Long, applying: Boolean = false): FirstWords {
        val tone = ParityLogic.tone(phone, applying)
        val (title, line) = ParityLogic.headline(phone, nowMs, applying)
        return when {
            phone.client == null -> FirstWords("Not set up", "Set up the VPN to protect this phone", "Tap to set it up", tone)
            phone.busy -> FirstWords(title, line, "", tone)
            phone.error != null -> FirstWords(if (phone.on) "Connected, with a problem" else "Not connected", phone.error, if (phone.on) "Tap to disconnect" else "Tap to try again", Tone.BAD)
            !phone.on -> FirstWords("Not connected", "Your traffic is not protected", "Tap to connect", tone)
            phone.answered && !ParityLogic.namesOpen(phone) -> FirstWords("Connected", connectedFor(phone, nowMs), "Tap to disconnect", tone)
            else -> FirstWords(title, line, "Tap to disconnect", tone)
        }
    }

    private fun connectedFor(phone: PhoneVpn, nowMs: Long): String {
        val minutes = (nowMs - phone.connectedSinceMs) / 60_000L
        val time = if (phone.connectedSinceMs <= 0L || minutes < 1L) "just now" else "for ${long(minutes)}"
        return if (phone.traffic == TrafficMode.SPLIT) "$time, only to your own network" else time
    }

    /** "2 hours 14 minutes" */
    fun long(minutes: Long): String {
        fun part(n: Long, word: String) = if (n == 0L) null else "$n $word${if (n == 1L) "" else "s"}"
        val days = minutes / 1440L
        val hours = minutes % 1440L / 60L
        return listOfNotNull(part(days, "day"), part(hours, "hour"), part(minutes % 60L, "minute").takeIf { days == 0L }).joinToString(" ")
    }

    /** Bytes a second between two looks; null when they can't be compared. */
    fun speed(before: Long, now: Long, ms: Long): Long? = if (ms <= 0L || now < before) null else (now - before) * 1000L / ms

    fun speedText(down: Long?, up: Long?): String =
        if (down == null || up == null) "Measuring…" else "${bits(down)} down, ${bits(up)} up"

    private fun bits(bytes: Long): String {
        val kbit = bytes * 8L / 1000L
        return if (kbit < 1000L) "$kbit kbit/s" else String.format(Locale.US, "%.1f Mbit/s", kbit / 1000.0)
    }

    /** The name in the list for no exit node: what that means depends on what goes through the VPN. */
    fun none(traffic: TrafficMode): String = if (traffic == TrafficMode.SPLIT) "No exit node" else "Your server"

    /** Where the internet leaves; [exit] is null when that is not known. */
    fun goingOut(exit: String?, traffic: TrafficMode): String = when {
        !exit.isNullOrEmpty() -> exit
        exit == null && traffic != TrafficMode.SPLIT -> "Not known yet"
        traffic == TrafficMode.SPLIT -> "The network you are on"
        else -> "Your server"
    }

    /** The public address websites see. [own] is the server's, "" when only its name is known. */
    fun seen(phone: PhoneVpn, exit: String?, addresses: Map<String, String>, own: String): String = when {
        phone.client == null || !phone.on || phone.traffic == TrafficMode.SPLIT -> "This network's address"
        !phone.answered || exit == null -> "Not known yet"
        exit.isEmpty() -> own.ifEmpty { "Your server's address" }
        else -> addresses[exit] ?: "The address of $exit"
    }

    fun exitState(row: ExitRow, traffic: TrafficMode): String = when {
        row.tone == Tone.WARN || row.option.node.isNotEmpty() -> when (row.tone) {
            Tone.OK -> if (row.option.direct) DIRECT else "Through your server. $SERVER"
            Tone.BAD -> "Not answering"
            else -> row.state
        }
        traffic == TrafficMode.SPLIT -> "Only your own network uses the VPN"
        else -> SERVER
    }

    /** What the server does when the exit node in use stops answering: its own setting for this device. */
    fun whenLost(links: LinksSnapshot?, client: String): String {
        val exit = links?.exits?.get(client).orEmpty()
        if (links == null || exit.isEmpty() || exit == client) return ""
        return if (client in links.fallback) {
            "If $exit stops answering, your internet goes out through your server until it is back."
        } else {
            "If $exit stops answering, your internet is blocked until it is back. You can choose another one here."
        }
    }
}
