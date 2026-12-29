package uk.devops.opsdesk

import java.util.Locale
import org.json.JSONObject

enum class TrafficMode { FULL, SPLIT, UNKNOWN }

/** Non-secret summary read from a WireGuard configuration text. */
data class ConfigSummary(
    val traffic: TrafficMode,
    val dnsServers: List<String>,
    val allowedIps: List<String>,
    val hasIpv4Default: Boolean,
    val hasIpv6Default: Boolean,
    val hasIpv6Address: Boolean,
    val mtu: Int?,
    val keepalive: Int?,
    val peerCount: Int,
) {
    val trafficLabel: String
        get() = when (traffic) {
            TrafficMode.FULL -> "All traffic"
            TrafficMode.SPLIT -> "Only my other devices"
            TrafficMode.UNKNOWN -> "Not known"
        }
}

data class ExitNode(
    val name: String,
    val alive: Boolean,
    val lostSeconds: Int,
    val devices: List<String>,
    /** This phone connects there by itself; its traffic does not pass the server. */
    val direct: Boolean = false,
) {
    val reachable: Boolean get() = alive && lostSeconds == 0

    val statusLabel: String
        get() = when {
            lostSeconds > 0 -> "Not answering"
            alive -> "Answering"
            else -> "Connecting"
        }
}

data class ExitDevice(val name: String, val full: Boolean)

data class ExitDns(val ok: Boolean, val text: String)

/** Another device, or a thing in a network, with what it can be called instead of its [address]; no name while the owner chose no ending. */
data class OtherDevice(val name: String, val address: String, val device: String)

data class LinksSnapshot(
    val nodes: List<ExitNode>,
    val exits: Map<String, String>,
    val fallback: Set<String>,
    val home: Set<String>,
    val dns: Map<String, ExitDns>,
    val devices: List<ExitDevice>,
    /** What this phone reaches by name; null: the server is from before there were any. */
    val others: List<OtherDevice>? = null,
) {
    /** Only nodes that offer themselves as exit nodes. */
    val exitNodes: List<ExitNode> get() = nodes

    fun device(name: String): ExitDevice? = devices.firstOrNull { it.name == name }
}

data class SetExitAnswer(val device: String, val node: String, val newConfig: Boolean)

data class ExitRoute(
    /** Current exit node name; empty means this server (or direct for split tunnel). */
    val node: String,
    val bad: Boolean,
    val summaryTitle: String,
    val statusText: String,
    val dns: ExitDns?,
    val fallbackHome: Boolean,
    val canChoose: Boolean,
    val cantChooseReason: String?,
)

data class ExitOption(
    val node: String,
    val label: String,
    val meta: String,
    val reachable: Boolean,
    val lost: Boolean,
    val current: Boolean,
    val direct: Boolean = false,
)

data class LeakReport(
    val checkedAtMs: Long,
    val tone: Tone,
    val title: String,
    val line: String,
    val dnsValue: String,
    val dnsSub: String,
    val ipv6Value: String,
    val ipv6Sub: String,
    val routesValue: String,
    val routesSub: String,
)

/**
 * Notices that a server died. WireGuard itself says nothing for three minutes, but whoever receives something answers within ten
 * seconds: what only goes out for longer goes nowhere. Keepalives get no answer, and are too small to count. The same rule as
 * desktop/internal/vpn/machine/flow.go.
 */
class Flow {
    private var rx = -1L
    private var tx = 0L
    private var since = 0L // it only goes out; 0: not now
    private var saw = 0L

    @Synchronized
    fun dead(nowMs: Long, rx: Long, tx: Long): Boolean {
        val gap = nowMs - saw > GAP_MS // the phone slept: what went out before says nothing
        saw = nowMs
        if (rx != this.rx || tx < this.tx || gap) {
            this.rx = rx
            this.tx = tx
            since = 0L
            return false
        }
        if (tx == this.tx) return false
        if (since == 0L) since = nowMs
        return nowMs - since >= DEAD_MS && tx - this.tx >= DEAD_BYTES
    }

    private companion object {
        const val DEAD_MS = 20_000L
        const val DEAD_BYTES = 250L
        const val GAP_MS = 10_000L
    }
}

object PhoneLogic {
    /** Whether the VPN [settings] are of the server whose page is at [address]; a name that is not known now counts as yes. */
    fun sameServer(settings: String, address: String, lookup: (String) -> List<String>): Boolean {
        val page = address.substringAfter("://").substringBefore('/').substringBeforeLast(':').trim('[', ']')
        val lines = settings.lineSequence().map { it.substringBefore('#') }
        fun value(key: String) = lines.firstOrNull { it.substringBefore('=').trim().equals(key, ignoreCase = true) }?.substringAfter('=')?.trim().orEmpty()
        val end = value("Endpoint").substringBeforeLast(':').trim('[', ']')
        val inside = value("DNS").split(',').map { it.trim() }
        if (page.equals(end, ignoreCase = true) || page in inside) return true
        val pages = lookup(page)
        return pages.isEmpty() || pages.any { it in inside } || lookup(end).any { it in pages }
    }

    private val IPV6_DEFAULT = setOf("::/0", "::0/0")

    /** Addresses that are no part of the internet: for private use, and those for tests, examples and groups. */
    private val UNUSED = (
        "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 " +
            "192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3"
        ).split(' ')
    private const val MAX_SERVER_NAME = 100
    private const val MAX_SERVER_TEXT = 200

    private fun serverName(value: String): String {
        val clean = value.replace(Regex("[\\p{Cntrl}\\u2028\\u2029]"), " ").trim()
        return if (clean.codePointCount(0, clean.length) <= MAX_SERVER_NAME) clean
        else clean.substring(0, clean.offsetByCodePoints(0, MAX_SERVER_NAME - 1)) + "…"
    }

    private fun serverText(value: String): String {
        val clean = value.replace(Regex("[\\p{Cntrl}\\u2028\\u2029]"), " ").trim()
        return if (clean.codePointCount(0, clean.length) <= MAX_SERVER_TEXT) clean
        else clean.substring(0, clean.offsetByCodePoints(0, MAX_SERVER_TEXT - 1)) + "…"
    }

    private fun serverString(obj: JSONObject, key: String): String =
        (obj.opt(key) as? String) ?: ""

    /**
     * Whether these ranges together hold all of the internet (IPv4). A file can list it in many pieces, without the private
     * addresses and without the server's own.
     */
    fun everything(ranges: List<String>): Boolean {
        var next = 0L
        for (r in (ranges + UNUSED).mapNotNull(::ipv4Range).sortedBy { it.first }) {
            if (r.first > next) return false
            next = maxOf(next, r.last + 1)
        }
        return next > 0xFFFF_FFFFL
    }

    private fun ipv4Range(range: String): LongRange? {
        val parts = range.substringBefore('/').split('.').map { it.toIntOrNull()?.takeIf { n -> n in 0..255 } ?: return null }
        val bits = range.substringAfter('/', "32").toIntOrNull()?.takeIf { it in 0..32 } ?: return null
        if (parts.size != 4) return null
        val size = 1L shl (32 - bits)
        val start = parts.fold(0L) { sum, n -> sum * 256 + n } / size * size
        return start until start + size
    }

    /** With all traffic in the VPN IPv6 has to go in as well: else Android lets it out past the VPN when the file does not name it. */
    fun withIpv6(settings: String): String {
        val summary = parseConfigSummary(settings)
        if (summary.traffic != TrafficMode.FULL || summary.hasIpv6Default) return settings
        return settings.lines().joinToString("\n") {
            if (it.substringBefore('=').trim().equals("AllowedIPs", ignoreCase = true)) it.substringBefore('#') + ", ::/0" else it
        }
    }

    /** Parses the non-secret fields of a WireGuard .conf file without storing or exposing keys. */
    fun parseConfigSummary(settings: String): ConfigSummary {
        var section = ""
        val dns = mutableListOf<String>()
        val allowed = mutableListOf<String>()
        val servers = mutableListOf<String>()
        var hasIpv6Addr = false
        var mtu: Int? = null
        var keepalive: Int? = null
        var peers = 0

        for (rawLine in settings.lineSequence()) {
            val line = rawLine.substringBefore('#').trim()
            if (line.isEmpty()) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length - 1).trim().lowercase(Locale.ROOT)
                if (section == "peer") peers++
                continue
            }
            val eq = line.indexOf('=')
            if (eq <= 0) continue
            val key = line.substring(0, eq).trim().lowercase(Locale.ROOT)
            val value = line.substring(eq + 1).trim()
            when (section) {
                "interface" -> when (key) {
                    "dns" -> value.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach(dns::add)
                    "address" -> if (value.contains(':')) hasIpv6Addr = true
                    "mtu" -> value.toIntOrNull()?.takeIf { it in 68..65_535 }?.let { mtu = it }
                }
                "peer" -> when (key) {
                    "allowedips" -> value.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach(allowed::add)
                    "endpoint" -> servers += value.substringBeforeLast(':')
                    "persistentkeepalive" -> value.toIntOrNull()?.takeIf { it in 0..65_535 }?.let { keepalive = it }
                }
            }
        }

        val hasV4Default = everything(allowed + servers)
        val hasV6Default = allowed.any { it in IPV6_DEFAULT } || allowed.containsAll(listOf("::/1", "8000::/1"))
        val traffic = when {
            allowed.isEmpty() -> TrafficMode.UNKNOWN
            hasV4Default -> TrafficMode.FULL
            else -> TrafficMode.SPLIT
        }
        return ConfigSummary(
            traffic = traffic,
            dnsServers = dns.distinct(),
            allowedIps = allowed.distinct(),
            hasIpv4Default = hasV4Default,
            hasIpv6Default = hasV6Default,
            hasIpv6Address = hasIpv6Addr,
            mtu = mtu,
            keepalive = keepalive,
            peerCount = peers,
        )
    }

    /** Turns a picked .conf file name into a client name the server accepts. */
    fun validateImportName(rawName: String, fallback: String = "phone"): String {
        val base = rawName.substringAfterLast('/').substringAfterLast('\\')
            .removeSuffix(".conf").removeSuffix(".CONF")
        val cleaned = base.lowercase(Locale.ROOT)
            .replace(Regex("[^a-z0-9._-]+"), "-")
            .trim('-', '.', '_')
            .take(15)
            .trim('-', '.', '_')
        val safeFallback = fallback.lowercase(Locale.ROOT)
            .replace(Regex("[^a-z0-9._-]+"), "-")
            .trim('-', '.', '_')
            .take(15)
            .trim('-', '.', '_')
            .takeIf { it.isNotEmpty() && it.any { c -> c.isLetter() } && it != "server" }
            ?: "phone"
        return if (cleaned.isNotEmpty() && cleaned.any { it.isLetter() } && cleaned != "server") cleaned else safeFallback
    }

    /** Parses the result of `links.list`. */
    fun parseLinks(result: JSONObject): LinksSnapshot {
        val nodesArray = result.optJSONArray("nodes")
        val nodes = buildList {
            if (nodesArray != null) {
                for (i in 0 until nodesArray.length()) {
                    val o = nodesArray.optJSONObject(i) ?: continue
                    if (o.opt("exit") as? Boolean != true) continue
                    val name = serverName(serverString(o, "name"))
                    if (name.isEmpty()) continue
                    val devArr = o.optJSONArray("devices")
                    val devs = buildList {
                        if (devArr != null) {
                            for (j in 0 until devArr.length()) {
                                val d = when (val value = devArr.opt(j)) {
                                    is String -> serverName(value)
                                    else -> ""
                                }
                                if (d.isNotEmpty()) add(d)
                            }
                        }
                    }
                    add(
                        ExitNode(
                            name = name,
                            alive = o.opt("alive") as? Boolean ?: false,
                            lostSeconds = (o.opt("lost") as? Number)?.toInt()?.coerceAtLeast(0) ?: 0,
                            devices = devs,
                            direct = o.opt("direct") as? Boolean ?: false,
                        ),
                    )
                }
            }
        }

        val exitsObj = result.optJSONObject("exits")
        val exits = buildMap {
            if (exitsObj != null) {
                val keys = exitsObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = serverName((exitsObj.opt(k) as? String) ?: "")
                    if (v.isNotEmpty()) put(k, v)
                }
            }
        }

        val fallback = stringSet(result, "fallback")
        val home = stringSet(result, "home")

        val dnsObj = result.optJSONObject("dns")
        val dns = buildMap {
            if (dnsObj != null) {
                val keys = dnsObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val d = dnsObj.optJSONObject(k) ?: continue
                    val text = serverText(serverString(d, "text"))
                    if (text.isNotEmpty()) put(k, ExitDns(d.opt("ok") as? Boolean ?: false, text))
                }
            }
        }

        val devArray = result.optJSONArray("devices")
        val devices = buildList {
            if (devArray != null) {
                for (i in 0 until devArray.length()) {
                    val d = devArray.optJSONObject(i) ?: continue
                    val name = serverName(serverString(d, "name"))
                    if (name.isNotEmpty()) add(ExitDevice(name, d.opt("full") as? Boolean ?: false))
                }
            }
        }

        val others = result.optJSONArray("names")?.let { list ->
            (0 until list.length()).mapNotNull { i ->
                val o = list.optJSONObject(i) ?: return@mapNotNull null
                OtherDevice(serverString(o, "name"), serverString(o, "address"), serverName(serverString(o, "device")))
                    .takeIf { OUR_NAME.matches(it.name) && ADDRESS.matches(it.address) }
            }
        }

        return LinksSnapshot(nodes, exits, fallback, home, dns, devices, others)
    }

    private val OUR_NAME = Regex("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?|") // empty: the owner chose no ending for the names yet
    private val ADDRESS = Regex("\\d{1,3}(\\.\\d{1,3}){3}")

    private fun stringSet(obj: JSONObject, key: String): Set<String> {
        val arr = obj.optJSONArray(key) ?: return emptySet()
        return buildSet {
            for (i in 0 until arr.length()) {
                val s = when (val value = arr.opt(i)) {
                    is String -> serverName(value)
                    else -> ""
                }
                if (s.isNotEmpty()) add(s)
            }
        }
    }

    /** Parses the result of `links.set_exit`. */
    fun parseSetExitResult(result: JSONObject): SetExitAnswer = SetExitAnswer(
        device = serverName(serverString(result, "device")),
        node = serverName(serverString(result, "node")),
        newConfig = result.optBoolean("new_config", false),
    )

    /** Describes where [device]'s internet leaves now, matching the desktop/web wording. */
    fun exitRoute(snapshot: LinksSnapshot, device: String): ExitRoute {
        val mapped = snapshot.exits[device].orEmpty()
        val at = if (mapped == device) "" else mapped
        val dev = snapshot.device(device)
        val gone = at.isNotEmpty() && snapshot.exitNodes.none { it.name == at && it.lostSeconds == 0 }
        val home = device in snapshot.home
        val fallbackHome = device in snapshot.fallback
        val statusText = when {
            home && at.isNotEmpty() -> "Out through this server until $at answers again"
            gone -> "$at is not answering, so its internet is blocked"
            at.isNotEmpty() -> {
                val node = snapshot.exitNodes.firstOrNull { it.name == at }
                if (node != null && !node.alive) "Connecting to $at" else "Out through $at"
            }
            dev?.full == true -> "Out through this server (full VPN)"
            dev != null -> "Straight out from the device; only VPN traffic comes here"
            else -> "This server"
        }
        val summaryTitle = if (at.isNotEmpty()) at else "this server"
        val cantChooseReason = when {
            dev == null -> "This device can't choose an exit node on this server."
            snapshot.exitNodes.isEmpty() && at.isEmpty() -> "No exit nodes are set up on this server yet."
            else -> null
        }
        return ExitRoute(
            node = at,
            bad = gone && !home,
            summaryTitle = summaryTitle,
            statusText = statusText,
            dns = if (gone) null else snapshot.dns[device],
            fallbackHome = fallbackHome,
            canChoose = cantChooseReason == null,
            cantChooseReason = cantChooseReason,
        )
    }

    /** Options for the exit-node picker: this server first, then every exit node, current ticked. */
    fun exitOptions(snapshot: LinksSnapshot, device: String): List<ExitOption> {
        val mapped = snapshot.exits[device].orEmpty()
        val current = if (mapped == device) "" else mapped
        val dev = snapshot.device(device)
        val list = mutableListOf(
            ExitOption(
                node = "",
                label = "This server",
                meta = if (dev?.full == false) "Direct internet; only VPN traffic uses the server" else "Use this server's internet connection",
                reachable = true,
                lost = false,
                current = current.isEmpty(),
            ),
        )
        if (current.isNotEmpty() && snapshot.exitNodes.none { it.name == current }) {
            list += ExitOption(
                node = current,
                label = "$current (gone)",
                meta = "No longer offered as an exit node",
                reachable = false,
                lost = true,
                current = true,
            )
        }
        snapshot.exitNodes.filter { it.name != device }
            .sortedWith(compareBy<ExitNode>({ it.lostSeconds > 0 }, { !it.alive }, { it.name.lowercase(Locale.ROOT) }))
            .forEach { n ->
                list += ExitOption(
                    node = n.name,
                    label = n.name,
                    meta = n.statusLabel,
                    reachable = n.reachable,
                    lost = n.lostSeconds > 0,
                    current = current == n.name,
                    direct = n.direct,
                )
            }
        return list
    }

    /** True when choosing [targetNode] will switch a split-tunnel phone to sending all internet traffic. */
    fun needsAllTrafficConfirm(snapshot: LinksSnapshot?, device: String, targetNode: String, localTraffic: TrafficMode): Boolean {
        if (targetNode.isEmpty()) return false
        val serverFull = snapshot?.device(device)?.full
        return serverFull == false || localTraffic == TrafficMode.SPLIT
    }

    /** True when this phone should fetch its WireGuard config again from the server. */
    fun shouldReloadSettings(freshConfig: Boolean, serverDeviceFull: Boolean?, localTraffic: TrafficMode): Boolean =
        freshConfig || (serverDeviceFull == true && localTraffic == TrafficMode.SPLIT)

    /** Builds an honest leak-check report from what Android reports for the active networks. */
    fun evaluateLeaks(
        vpnOn: Boolean,
        config: ConfigSummary?,
        vpnDns: List<String>,
        vpnHasIpv6Addr: Boolean,
        vpnHasDefaultV4: Boolean,
        vpnHasDefaultV6: Boolean,
        otherHasIpv6Addr: Boolean,
        otherHasDefaultV6: Boolean,
        nowMs: Long,
    ): LeakReport {
        if (!vpnOn) {
            return LeakReport(
                checkedAtMs = nowMs,
                tone = Tone.IDLE,
                title = "VPN is off",
                line = "Turn the VPN on first to check DNS and routes.",
                dnsValue = config?.dnsServers?.joinToString(", ")?.ifEmpty { "None set" } ?: "Not set",
                dnsSub = "From the settings",
                ipv6Value = "Not checked",
                ipv6Sub = "VPN is off",
                routesValue = config?.trafficLabel ?: "Not known",
                routesSub = "From the settings",
            )
        }

        val dnsValue = vpnDns.joinToString(", ").ifEmpty { "None reported" }
        val expectedDns = config?.dnsServers.orEmpty()
        val unexpectedDns = if (expectedDns.isNotEmpty()) vpnDns.filter { it !in expectedDns } else emptyList()
        val dnsOk = vpnDns.isNotEmpty() && unexpectedDns.isEmpty()

        val ipv6Outside = otherHasDefaultV6 && !vpnHasDefaultV6
        val ipv6Value = when {
            vpnHasDefaultV6 -> "Inside the VPN"
            ipv6Outside && otherHasIpv6Addr -> "Outside the VPN"
            vpnHasIpv6Addr -> "Address only"
            otherHasIpv6Addr -> "Not routed"
            else -> "None active"
        }
        val ipv6Sub = when {
            vpnHasDefaultV6 -> "Default IPv6 route uses the VPN"
            ipv6Outside -> "Active IPv6 network bypasses the VPN"
            else -> "Checked on Android's network view"
        }

        val isFull = config?.traffic == TrafficMode.FULL
        val routesValue = when {
            vpnHasDefaultV4 && vpnHasDefaultV6 -> "All IPv4 & IPv6"
            vpnHasDefaultV4 -> "All IPv4"
            else -> "Selected networks"
        }
        val routesSub = when {
            vpnHasDefaultV4 -> "Default route goes through the VPN"
            else -> "Only VPN networks go through the VPN"
        }

        val problems = mutableListOf<String>()
        if (vpnDns.isEmpty()) problems += "no DNS server is set on the VPN network"
        if (unexpectedDns.isNotEmpty()) problems += "Android uses DNS outside the settings (${unexpectedDns.joinToString(", ")})"
        if (isFull && ipv6Outside) problems += "IPv6 traffic has a route outside the VPN"
        if (isFull && !vpnHasDefaultV4) problems += "Android did not give the VPN the default IPv4 route"

        val (tone, title, line) = when {
            problems.isNotEmpty() -> Triple(
                Tone.BAD,
                "Possible leak",
                "Check found: ${problems.joinToString("; ")}.",
            )
            !isFull -> Triple(
                Tone.OK,
                "Split tunnel active",
                "VPN DNS is in place ($dnsValue). Other internet traffic goes directly by choice.",
            )
            dnsOk -> Triple(
                Tone.OK,
                "No leak found in Android settings",
                "Android routes traffic and DNS through the VPN. This check cannot see apps that bypass system DNS.",
            )
            else -> Triple(
                Tone.WARN,
                "Check result",
                "VPN DNS: $dnsValue. Routes: $routesValue.",
            )
        }

        return LeakReport(
            checkedAtMs = nowMs,
            tone = tone,
            title = title,
            line = line,
            dnsValue = dnsValue,
            dnsSub = if (unexpectedDns.isNotEmpty()) "Differs from settings" else "On the VPN network",
            ipv6Value = ipv6Value,
            ipv6Sub = ipv6Sub,
            routesValue = routesValue,
            routesSub = routesSub,
        )
    }

    fun formatBytes(bytes: Long): String {
        val n = bytes.coerceAtLeast(0L)
        return when {
            n >= 1L shl 30 -> String.format(Locale.US, "%.1f GB", n.toDouble() / (1L shl 30))
            n >= 1L shl 20 -> String.format(Locale.US, "%.1f MB", n.toDouble() / (1L shl 20))
            n >= 1L shl 10 -> "${n shr 10} kB"
            else -> "$n B"
        }
    }

    fun formatDuration(seconds: Long): String {
        val sec = seconds.coerceAtLeast(0L)
        val d = sec / 86_400L
        val h = (sec % 86_400L) / 3_600L
        val m = (sec % 3_600L) / 60L
        return when {
            d > 0 && h > 0 -> "$d d $h h"
            d > 0 -> "$d d"
            h > 0 && m > 0 -> "$h h $m min"
            h > 0 -> "$h h"
            m > 0 -> "$m min"
            else -> "just now"
        }
    }

    fun formatAgo(epochMs: Long, nowMs: Long): String {
        if (epochMs <= 0L) return "Never"
        val sec = ((nowMs - epochMs) / 1000L).coerceAtLeast(0L)
        val d = formatDuration(sec)
        return if (d == "just now") d else "$d ago"
    }
}
