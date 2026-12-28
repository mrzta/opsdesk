package uk.devops.opsdesk

import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyFormatException
import com.wireguard.crypto.KeyPair
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/**
 * An exit node this phone connects to by itself: the internet goes straight there, and the server never carries it.
 * Android gives an app one tunnel, so it has two ends: the exit node for everything, and the server for itself alone.
 */
data class DirectExit(val name: String, val publicKey: String, val endpoint: String, val address: String, val dns: List<String>) {
    fun json(): String = JSONObject().put("name", name).put("public_key", publicKey).put("endpoint", endpoint)
        .put("address", address).put("dns", JSONArray(dns)).toString()

    /** The [settings] of the server with this exit node in front. Android sends from the first address by itself. */
    fun into(settings: String): String {
        val own = mutableListOf<String>()
        val peer = mutableListOf<String>()
        var section = ""
        var mine = ""
        for (raw in settings.lineSequence()) {
            val line = raw.substringBefore('#').trim()
            if (line.startsWith("[")) {
                section = line.lowercase()
                continue
            }
            val key = line.substringBefore('=').trim().lowercase()
            when {
                line.isEmpty() -> Unit
                section == "[interface]" && key == "address" -> mine = mine.ifEmpty { ipv4(line.substringAfter('=')) }
                section == "[interface]" && key != "dns" -> own += line
                section == "[peer]" && key != "allowedips" -> peer += line
            }
        }
        val server = serverOf(mine)
        return (
            listOf("[Interface]") + own +
                "Address = $address/32${if (mine.isEmpty()) "" else ", $mine/32"}" + "DNS = ${dns.joinToString(", ")}" +
                // IPv6 goes in as well and ends there: it must not go around the VPN.
                listOf("[Peer]", "PublicKey = $publicKey", "Endpoint = $endpoint", "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25") +
                if (server.isEmpty()) emptyList() else listOf("[Peer]") + peer + "AllowedIPs = $server/32"
            ).joinToString("\n")
    }

    companion object {
        private val IPV4 = Regex("""(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}""")
        private val KEY = Regex("[A-Za-z0-9+/]{43}=")

        /** Null when anything in it is not what it has to be: all of it goes into the settings of WireGuard. */
        fun parse(o: JSONObject?): DirectExit? {
            if (o == null) return null
            val dns = o.optJSONArray("dns")
            val servers = (0 until (dns?.length() ?: 0)).map { dns?.optString(it).orEmpty() }
            val exit = DirectExit(o.optString("name"), o.optString("public_key"), o.optString("endpoint"), o.optString("address"), servers)
            val port = exit.endpoint.substringAfter(':', "").toIntOrNull() ?: 0
            val good = exit.name.isNotEmpty() && KEY.matches(exit.publicKey) && IPV4.matches(exit.endpoint.substringBefore(':')) &&
                port in 1..65_535 && IPV4.matches(exit.address) && servers.isNotEmpty() && servers.all(IPV4::matches)
            return exit.takeIf { good }
        }

        fun parse(saved: String?): DirectExit? = try {
            saved?.let { parse(JSONObject(it)) }
        } catch (_: JSONException) {
            null
        }

        private fun ipv4(list: String): String =
            list.split(',').map { it.trim().substringBefore('/') }.firstOrNull(IPV4::matches).orEmpty()

        /** This phone's own IPv4 address in the VPN, or "". */
        fun ownAddress(settings: String): String {
            var section = ""
            for (raw in settings.lineSequence()) {
                val line = raw.substringBefore('#').trim()
                if (line.startsWith("[")) section = line.lowercase()
                if (section == "[interface]" && line.substringBefore('=').trim().equals("Address", ignoreCase = true)) {
                    ipv4(line.substringAfter('=')).takeIf { it.isNotEmpty() }?.let { return it }
                }
            }
            return ""
        }

        /** An OpsDesk server has the first address of the VPN, which is a /24. */
        fun serverOf(own: String): String =
            if (own.isEmpty()) "" else (own.substringBeforeLast('.') + ".1").takeIf { it != own }.orEmpty()
    }
}

/** What [DeviceApi] needs of [Vpn]. */
interface ExitLink : ExitVpn {
    /** The exit node this phone connects to by itself, or null. */
    fun straight(): DirectExit?

    /** It has not answered for a while: the server has to make this phone known there again. */
    fun straightLost(): Boolean

    /** Uses this one from now on; null: out through the server. Null when it worked, otherwise why not. */
    suspend fun goStraight(exit: DirectExit?): String?
}

/**
 * The server as this phone itself sees it, without anybody signing in: only its own exit node. The request leaves from
 * the phone's address in the VPN, so it can only go through the tunnel, and WireGuard has proven who is at both ends.
 */
class DeviceApi(private val link: ExitLink, private val own: String, private val server: String, private val ports: List<Int>) :
    Api("https://$server", null) {
    private var port = 0
    private var certificate = ""
    @Volatile private var reachable = emptyList<String>() // the exit nodes this phone can go to by itself

    override fun settings(client: String): String = link.savedSettings() ?: throw ApiError("The VPN is not set up on this phone.")

    override fun read(op: String): JSONObject {
        if (op != "links.list") throw ApiError("This phone can only choose its own exit node.")
        val me = ask("GET", "/api/v1/device", null).optJSONObject("me") ?: throw ApiError(UNREACHABLE)
        val direct = strings(me, "direct")
        reachable = direct
        val given = me.optString("exit")
        // One the server still carries although this phone can go there itself, or one that stopped answering.
        val make = given.takeIf { it in direct } ?: link.straight()?.name?.takeIf { link.straightLost() }
        val now = System.nanoTime() / 1_000_000
        if (make != null && (lastTry == 0L || now - lastTry > AGAIN_MS)) {
            lastTry = now
            try {
                straight(make)
            } catch (_: ApiError) {
                // The list below shows that it does not answer; it is tried again later.
            }
        }
        val mine = link.straight()
        val lost = mine != null && link.straightLost()
        val nodes = strings(me, "choices").map {
            val gone = lost && it == mine?.name
            JSONObject().put("name", it).put("exit", true).put("alive", !gone).put("lost", if (gone) 1 else 0).put("direct", it in direct)
        }
        val client = link.phone.value.client.orEmpty()
        val full = mine != null || link.phone.value.traffic != TrafficMode.SPLIT
        return JSONObject().put("nodes", JSONArray(nodes)).put("exits", JSONObject().put(client, mine?.name ?: given))
            .put("devices", JSONArray(listOf(JSONObject().put("name", client).put("full", full))))
    }

    override fun change(op: String, input: JSONObject): JSONObject {
        if (op != "links.set_exit") throw ApiError("This phone can only choose its own exit node.")
        val node = input.optString("node")
        if (!straight(node)) {
            // Never through the server without being told: it was chosen as one that does not see the traffic.
            if (node in reachable || node == link.straight()?.name) {
                throw ApiError("The server can't connect this phone straight to $node now. Nothing was changed on this phone.", "exit")
            }
            if (link.straight() != null) runBlocking { link.goStraight(null) }?.let { throw ApiError(it, "exit") }
        }
        return JSONObject().put("device", input.optString("device")).put("node", node).put("new_config", false)
    }

    /** Tells the server; true when this phone now connects to [node] by itself. */
    private fun straight(node: String): Boolean {
        val body = JSONObject().put("exit", node)
        if (node.isNotEmpty()) body.put("public_key", publicKey(settings("")))
        val answer = ask("POST", "/api/v1/device/exit", body.toString()).optJSONObject("direct") ?: return false
        val exit = DirectExit.parse(answer)?.takeIf { it.name == node } ?: throw ApiError("The server's answer about $node can't be used.", "exit")
        runBlocking { link.goStraight(exit) }?.let { throw ApiError(it, "exit") }
        return true
    }

    private fun strings(o: JSONObject, name: String): List<String> {
        val a = o.optJSONArray(name) ?: return emptyList()
        return (0 until a.length()).mapNotNull { a.opt(it) as? String }.filter { it.isNotEmpty() }
    }

    private fun connect(to: Int): Socket {
        val s = Socket()
        try {
            s.bind(InetSocketAddress(own, 0))
            s.connect(InetSocketAddress(server, to), TIMEOUT_MS)
            s.soTimeout = ANSWER_MS
            return s
        } catch (e: IOException) {
            s.close()
            throw e
        }
    }

    /** The certificate is whatever the server has: that this is the server is known from WireGuard. */
    private fun find() {
        if (port != 0) return
        var last: IOException? = null
        for (p in ports) {
            try {
                connect(p).use { Tls.look(it, server, p) }?.let {
                    certificate = it
                    port = p
                    return
                }
            } catch (e: IOException) {
                last = e
            }
        }
        throw last ?: IOException("no certificate")
    }

    @Synchronized
    private fun ask(method: String, path: String, body: String?): JSONObject {
        val (status, text) = try {
            find()
            connect(port).use { plain ->
                val s = Tls.pinnedFactory(certificate).createSocket(plain, server, port, true) as SSLSocket
                s.startHandshake()
                val sent = body?.toByteArray() ?: ByteArray(0)
                val type = if (body == null) "" else "Content-Type: application/json\r\nContent-Length: ${sent.size}\r\n"
                val head = "$method $path HTTP/1.0\r\nHost: $server:$port\r\nX-OpsDesk-Device: 1\r\nAccept: application/json\r\n${type}Connection: close\r\n\r\n"
                s.outputStream.write(head.toByteArray() + sent)
                s.outputStream.flush()
                answer(s.inputStream)
            }
        } catch (_: SSLException) {
            port = 0 // the server may have a new certificate
            throw ApiError("A secure connection to the server could not be made.")
        } catch (_: IOException) {
            throw ApiError(UNREACHABLE)
        }
        val page = try {
            JSONObject(text)
        } catch (_: JSONException) {
            JSONObject()
        }
        if (status == 200 && page.optBoolean("ok")) return page.optJSONObject("result") ?: JSONObject()
        val error = page.optJSONObject("error")
        throw when {
            status == 403 -> ApiError("The server does not know this phone as one of its devices.", "forbidden")
            error == null || status == 401 -> ApiError("The server has to be updated before this phone can choose its exit node.", "old_server")
            else -> ApiError(error.optString("message").ifEmpty { "The server refused that exit node." }, error.optString("code").ifEmpty { "exit" })
        }
    }

    private fun answer(from: InputStream): Pair<Int, String> {
        fun line(): String {
            val out = StringBuilder()
            while (true) {
                val c = from.read()
                if (c < 0 || c == '\n'.code) return out.toString().trimEnd('\r')
                if (out.length > MAX_LINE) throw IOException("too long")
                out.append(c.toChar())
            }
        }
        val status = line().split(' ').getOrNull(1)?.toIntOrNull() ?: throw IOException("no answer")
        var length = MAX_BODY
        while (true) {
            val h = line().ifEmpty { break }
            if (h.substringBefore(':').equals("Content-Length", ignoreCase = true)) {
                length = h.substringAfter(':').trim().toIntOrNull()?.coerceIn(0, MAX_BODY) ?: throw IOException("bad length")
            }
        }
        val body = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8 * 1024)
        while (body.size() < length) {
            val n = from.read(buffer, 0, minOf(buffer.size, length - body.size()))
            if (n < 0) break
            body.write(buffer, 0, n)
        }
        return status to body.toString("UTF-8")
    }

    companion object {
        private const val AGAIN_MS = 60_000L
        private const val ANSWER_MS = 45_000 // the server asks the provider meanwhile
        private const val MAX_LINE = 8 * 1024
        private const val MAX_BODY = 1024 * 1024
        private const val PORT = 8090

        @Volatile private var lastTry = 0L

        /** Null while the VPN is off or not set up: the server is asked through it only. */
        fun of(vpn: ExitLink, address: String?): DeviceApi? {
            if (!vpn.phone.value.on || vpn.phone.value.client == null) return null
            val own = vpn.savedSettings()?.let(DirectExit::ownAddress).orEmpty()
            val server = DirectExit.serverOf(own).ifEmpty { return null }
            val saved = address?.substringAfter("://")?.substringBefore('/')?.let { it.substringAfterLast(':', "443").toIntOrNull() }
            return DeviceApi(vpn, own, server, listOfNotNull(PORT, saved).distinct())
        }

        /** The public half of the key in WireGuard settings. */
        fun publicKey(settings: String): String {
            val private = ParityExit.key(settings) ?: throw ApiError("The VPN settings on this phone have no key.", "exit")
            return try {
                KeyPair(Key.fromBase64(private)).publicKey.toBase64()
            } catch (_: KeyFormatException) {
                throw ApiError("The key in the VPN settings on this phone can't be used.", "exit")
            }
        }
    }
}
