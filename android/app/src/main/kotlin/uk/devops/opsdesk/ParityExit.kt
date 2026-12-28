package uk.devops.opsdesk

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** What the Windows app does around a change of the exit node, for [ExitController]. */
object ParityExit {
    private const val NEWS_MS = 180_000L
    private const val LOOK_MS = 1_000L

    /** The private key in WireGuard settings. Only ever compared: never shown, logged or sent. */
    private fun key(settings: String): String? {
        var own = false
        for (raw in settings.lineSequence()) {
            val line = raw.substringBefore('#').trim()
            if (line.startsWith("[")) own = line.equals("[Interface]", ignoreCase = true)
            if (own && line.substringBefore('=').trim().equals("PrivateKey", ignoreCase = true)) {
                return line.substringAfter('=', "").trim().ifEmpty { null }
            }
        }
        return null
    }

    /** Whether both are of one device. A device of the same name on another server, or a newer one, has another key. */
    fun sameDevice(saved: String?, fromServer: String): Boolean {
        val mine = saved?.let(::key) ?: return false
        return mine == key(fromServer)
    }

    /** Null when [client] on this server is this phone; otherwise why nothing may be changed. Blocks; throws [SignedOut]. */
    fun notThisPhone(api: Api, client: String, saved: String?): String? = try {
        if (sameDevice(saved, api.settings(client))) null else otherDevice(client)
    } catch (e: SignedOut) {
        throw e
    } catch (e: ApiError) {
        e.message ?: "The server could not be asked about this phone."
    }

    fun otherDevice(client: String) =
        "The server has another device called $client. Set up this phone again to choose its exit node here."

    /** The address the internet sees for each exit node, as far as the server knows it. Blocks. */
    fun addresses(api: Api): Map<String, String> = try {
        val nodes = api.read("links.list").optJSONArray("nodes")
        (0 until (nodes?.length() ?: 0)).mapNotNull { nodes?.optJSONObject(it) }
            .associate { it.optString("name") to it.optString("address") }.filterValues { it.isNotEmpty() }
    } catch (_: ApiError) {
        emptyMap() // the news is also right without them
    }

    /**
     * What to tell after [node] was chosen. As on Windows it waits until the VPN is connected, at most three minutes;
     * null when there is nothing true to tell by then.
     */
    suspend fun told(api: Api, vpn: ExitVpn, node: String): String? = withContext(Dispatchers.IO) {
        if (!vpn.phone.value.on) return@withContext "Exit node saved. This phone does not use it yet."
        val connected = withTimeoutOrNull(NEWS_MS) {
            while (true) {
                vpn.look()
                val phone = vpn.phone.value
                if (phone.on && phone.answered && !phone.busy) break
                delay(LOOK_MS)
            }
            true
        }
        if (connected == null) return@withContext null
        ParityLogic.exitNews(node, addresses(api)[node].orEmpty(), vpn.phone.value.traffic)
    }
}
