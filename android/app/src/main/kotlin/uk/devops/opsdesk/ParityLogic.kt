package uk.devops.opsdesk

import java.util.Locale
import org.json.JSONObject

data class Fact(val value: String, val sub: String)

/** What `app.status` says: the same operation the Windows app reads. */
data class ServerStatus(
    val version: String,
    val name: String,
    val down: Boolean,
    /** Exit nodes that do not answer now. */
    val lostExits: Set<String>,
    /** Parts the server could not read: an empty list of those is not good news. */
    val missing: Set<String>,
)

/** One line of the exit node list. [tone] is null when there is no state to show. */
data class ExitRow(val option: ExitOption, val name: String, val address: String, val state: String, val tone: Tone?)

/** The words and rules of desktop/internal/window/state.go, for a phone. */
object ParityLogic {
    private const val MAX_LIST = 100
    private const val MAX_TITLE = 100

    private fun string(o: JSONObject, key: String): String =
        (o.opt(key) as? String) ?: ""

    /** Text from the server without control characters, and not endless. */
    fun clean(text: String, most: Int): String {
        val shown = buildString {
            for (c in text) {
                when {
                    c == '\n' || c == '\r' || c == '\t' -> append(' ')
                    c.isISOControl() || c == '\u2028' || c == '\u2029' -> Unit
                    else -> append(c)
                }
            }
        }.trim()
        if (shown.codePointCount(0, shown.length) <= most) return shown
        return shown.substring(0, shown.offsetByCodePoints(0, most - 1)) + "…"
    }

    fun status(o: JSONObject): ServerStatus {
        val exits = o.optJSONObject("exits")
        return ServerStatus(
            version = clean(string(o, "version"), 60),
            name = clean(string(o, "server_name"), MAX_TITLE),
            down = o.optJSONObject("health")?.let { ((it.opt("state") as? String) ?: "") }?.equals("down", ignoreCase = true) == true,
            lostExits = if (exits == null) emptySet() else list(exits, "nodes").filter { ((it.opt("lost") as? Number)?.toInt() ?: 0) > 0 }.map { clean(string(it, "name"), MAX_TITLE) }.filter { it.isNotEmpty() }.toSet(),
            missing = o.optJSONArray("missing")?.let { m -> (0 until m.length()).map { i -> (m.opt(i) as? String)?.let { clean(it, MAX_TITLE) }.orEmpty() }.filter { it.isNotEmpty() } }.orEmpty().toSet(),
        )
    }

    private fun list(o: JSONObject, name: String): List<JSONObject> {
        val all = o.optJSONArray(name) ?: return emptyList()
        return (0 until minOf(all.length(), MAX_LIST)).mapNotNull { all.optJSONObject(it) }
    }

    /** The server's state in a few words; [status] is null until it has been read. */
    fun server(status: ServerStatus?, reachable: Boolean): Pair<Tone, String> = when {
        status == null || !reachable -> Tone.IDLE to "Not connected"
        status.down -> Tone.BAD to "Server health is down"
        status.missing.isNotEmpty() -> Tone.WARN to "Some parts could not be read"
        else -> Tone.OK to "Connected"
    }

    /** The colour of the status card. */
    fun tone(phone: PhoneVpn, applying: Boolean = false): Tone = when {
        phone.client == null -> Tone.IDLE
        phone.busy -> if (phone.on && !applying) Tone.IDLE else Tone.WARN
        phone.error != null -> Tone.BAD
        !phone.on -> Tone.IDLE
        namesOpen(phone) -> Tone.WARN
        phone.answered -> Tone.OK
        phone.onHold -> Tone.WARN
        phone.lockdown == true -> Tone.BAD
        else -> Tone.WARN
    }

    /** Settings without a DNS server: Android then asks the network it is on for every name, past the VPN. */
    fun namesOpen(phone: PhoneVpn): Boolean = phone.answered && phone.traffic == TrafficMode.FULL && phone.dnsServers.none(DNS_SERVER::matches)

    private val DNS_SERVER = Regex("""[\d.]+|.*:.*""") // a file can also name search domains there

    /** The settings of Android itself let traffic past the VPN while it starts or switches. */
    fun mayPass(phone: PhoneVpn): Boolean = phone.client != null && phone.lockdown == false

    /** The title and the line of the status card. [applying]: the settings for another exit node are put in place. */
    fun headline(phone: PhoneVpn, nowMs: Long, applying: Boolean = false): Fact {
        val seconds = (nowMs - phone.connectedSinceMs) / 1000L
        return when {
            phone.client == null -> Fact("Not set up", "Use this app for the VPN to protect this phone, or import a WireGuard file.")
            phone.busy && applying -> Fact("Reconnecting…", "Putting the settings for the new exit node in place.")
            phone.busy && phone.on -> Fact("Switching off…", "Disconnecting the VPN.")
            phone.busy -> Fact("Connecting…", "Contacting your server. This can take a few seconds.")
            !phone.on -> Fact("Not protected", "Your internet traffic goes directly, not through the VPN.")
            namesOpen(phone) -> Fact(
                "Connected, but names are not protected",
                "Your VPN file names no DNS server, so the network you are on sees which sites you look up. Add a DNS line to the file.",
            )
            phone.answered && (phone.connectedSinceMs <= 0L || seconds < 60L) -> Fact("Protected", "Connected just now")
            phone.answered -> Fact("Protected", "Connected for ${PhoneLogic.formatDuration(seconds)}")
            phone.onHold -> hold(phone, nowMs)
            phone.lockdown == true -> Fact("Internet blocked until the VPN is back", "Your server does not answer, and Android blocks connections without VPN.")
            phone.lastHandshakeMs > 0L -> Fact("Reconnecting…", "The VPN connection dropped. Trying to bring it back.")
            else -> Fact("Connecting…", "Contacting your server. This can take a few seconds.")
        }
    }

    private const val CALM_MS = 10_000L // so long nothing is wrong yet

    /** Whether the person waits for longer than usual, so that the ways out are shown. */
    fun waitsLong(phone: PhoneVpn, nowMs: Long): Boolean = phone.onHold && nowMs - phone.connectedSinceMs > CALM_MS

    /** While nothing goes out: what this phone waits for, and after a while why. */
    private fun hold(phone: PhoneVpn, nowMs: Long): Fact {
        val exit = phone.exit.orEmpty()
        val calm = when {
            exit.isNotEmpty() -> "Nothing goes out until it is there."
            phone.lastHandshakeMs == 0L -> "Contacting your server. This can take a few seconds."
            else -> "Asking your server where your internet goes out. Nothing goes out until then."
        }
        val late = when {
            exit.isEmpty() && phone.lastHandshakeMs == 0L -> "Your server does not answer, so nothing goes out. Restart the server on your hosting " +
                "company's website. Disconnect gives this phone its normal internet back, without the VPN."
            phone.trouble.isNotEmpty() -> "${phone.trouble} Nothing goes out meanwhile. The app tries again by itself."
            exit.isNotEmpty() && !phone.held -> "It does not answer, so nothing goes out. The app connects again by itself."
            else -> calm
        }
        return Fact(if (exit.isEmpty()) "Connecting…" else "Connecting to $exit…", if (waitsLong(phone, nowMs)) late else calm)
    }

    /**
     * Where this phone's internet goes now. [exit] is the exit node, "" for the server itself, null when not known.
     * Without the VPN's own DNS Android asks the network it is on, so unlike on Windows names still work.
     */
    fun internet(phone: PhoneVpn, exit: String?, lost: Boolean): Fact = when {
        phone.client == null || !phone.on -> Fact("Not through the VPN", "Direct connection")
        phone.traffic == TrafficMode.SPLIT -> Fact("Not through the VPN", "Only your own networks use it")
        phone.onHold -> Fact("On hold", "Nothing goes out until the exit node is there")
        !phone.answered -> Fact("Connecting", "Not protected yet")
        phone.traffic == TrafficMode.UNKNOWN -> Fact("Unknown", "")
        phone.dnsServers.isEmpty() -> Fact("Through the VPN", "Your server gives no DNS server")
        exit == null -> Fact("Through the VPN", "Exit node not known")
        exit.isEmpty() -> Fact("Through the VPN", "Through your server")
        lost -> Fact("Through $exit", "It does not answer")
        else -> Fact("Through $exit", "Leaves from the exit node")
    }

    /** The exit node in use for [internet], and whether it does not answer. "home": the server has taken over for it. */
    fun exitNow(state: ExitUiState, client: String): Pair<String?, Boolean> {
        val links = state.snapshot ?: return state.lastKnownExit to false
        return if (client in links.home) "" to false else links.exits[client].orEmpty() to PhoneLogic.exitRoute(links, client).bad
    }

    /** Without an answer of the server only what was in use the last time, or nothing. */
    fun exitOptions(state: ExitUiState, client: String): List<ExitOption> {
        state.snapshot?.let { return PhoneLogic.exitOptions(it, client) }
        val last = state.lastKnownExit ?: return emptyList()
        return listOf(ExitOption(last, last, "The last time it was read", reachable = false, lost = false, current = true))
    }

    /**
     * The list as it is drawn. [addresses] are the public ones that are known, [read] is false for what was only
     * remembered, and [changingTo] is the choice that is on its way.
     */
    fun exitRows(
        options: List<ExitOption>,
        traffic: TrafficMode,
        addresses: Map<String, String> = emptyMap(),
        read: Boolean = true,
        changingTo: String? = null,
    ): List<ExitRow> = options.map { o ->
        val none = o.node.isEmpty()
        val busy = changingTo == o.node
        ExitRow(
            option = o,
            name = if (none) "Your server" else o.label,
            address = addresses[o.node].orEmpty(),
            state = when {
                busy -> "Changing…"
                !none || !read || traffic == TrafficMode.UNKNOWN -> o.meta
                traffic == TrafficMode.SPLIT -> "Not through the VPN"
                else -> "Through your server"
            },
            tone = when {
                busy -> Tone.WARN
                none -> null
                !read -> Tone.IDLE
                o.lost -> Tone.BAD
                o.reachable -> Tone.OK
                else -> Tone.WARN
            },
        )
    }

    /** Whether [exitLine] tells of something that is wrong. */
    fun exitBad(state: ExitUiState, client: String, signedIn: Boolean): Boolean = when {
        state.changing || state.reloadingConfig || !signedIn || state.signedOut -> false
        else -> state.error != null || state.snapshot?.let { PhoneLogic.exitRoute(it, client).bad } == true
    }

    /** A fingerprint that only breaks between its pairs, so that it can be compared line by line. */
    fun fingerprint(sha256: String): String = sha256.replace(":", ":\u200B")

    /** The line under the exit nodes. */
    fun exitLine(state: ExitUiState, client: String, signedIn: Boolean): String {
        val route = state.snapshot?.let { PhoneLogic.exitRoute(it, client) }
        return when {
            state.changing || state.reloadingConfig -> "Changing exit node…"
            !signedIn || state.signedOut -> "Connect to choose another exit node."
            state.error != null -> state.error
            route == null -> if (state.loading) "Checking exit nodes…" else "Exit nodes could not be read"
            route.cantChooseReason != null -> route.cantChooseReason
            route.bad || client in (state.snapshot.home).orEmpty() -> route.statusText + "."
            state.result != null -> state.result
            else -> route.dns?.text.orEmpty()
        }
    }

    /** After the exit node changed. Only true once the phone really uses it: see [ParityExit.told]. */
    fun exitNews(node: String, address: String, traffic: TrafficMode): String = when {
        node.isEmpty() && traffic != TrafficMode.FULL -> "No exit node. The internet of this phone does not go through the VPN."
        node.isEmpty() -> "Your internet now leaves through your server."
        traffic != TrafficMode.FULL -> "Exit node saved. This phone does not use it yet."
        address.isEmpty() -> "Your internet now leaves through $node."
        else -> "Your internet now leaves through $node ($address)."
    }

    /** The public address in "1.2.3.4:51820" or "[2a00::1]:51820", or "" when it is not one. */
    fun publicAddress(endpoint: String): String {
        val host = endpoint.substringBeforeLast(':', "").removeSurrounding("[", "]")
        val known = if (':' in host) publicV6(host) else publicV4(host)
        return if (known) host else ""
    }

    private fun publicV4(host: String): Boolean {
        val n = host.split('.').map { p -> p.takeIf { it.length in 1..3 && it.all { c -> c in '0'..'9' } }?.toInt() ?: return false }
        if (n.size != 4 || n.any { it > 255 }) return false
        val (a, b, c) = n
        return when (a) {
            0, 10, 127 -> false
            100 -> b !in 64..127
            169 -> b != 254
            172 -> b !in 16..31
            192 -> !(b == 168 || (b == 0 && (c == 0 || c == 2)))
            198 -> !(b == 18 || b == 19 || (b == 51 && c == 100))
            203 -> !(b == 0 && c == 113)
            else -> a < 224
        }
    }

    /** Only 2000::/3 is in public use, and 2001:db8::/32 in it is for examples. */
    private fun publicV6(host: String): Boolean {
        if (!host.all { it == ':' || it.digitToIntOrNull(16) != null }) return false
        val groups = host.lowercase(Locale.ROOT).split(':')
        val first = groups[0].toIntOrNull(16) ?: return false
        if (groups[0].length != 4 || first !in 0x2000..0x3FFF) return false
        return !(first == 0x2001 && groups[1].trimStart('0') == "db8")
    }
}
