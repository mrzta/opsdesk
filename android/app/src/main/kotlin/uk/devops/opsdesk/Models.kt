package uk.devops.opsdesk

import org.json.JSONObject

/** How a state should look; the server decides it, together with the label. */
enum class Tone { OK, WARN, BAD, WAIT, IDLE;
    companion object {
        fun of(name: String) = entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: IDLE
    }
}

data class VpnStatus(
    val label: String,
    val tone: Tone,
    val detail: String,
    val online: Int,
    val total: Int,
)

data class Device(
    val id: String,
    val name: String,
    /** The VPN client's own name: the key for switching it on and off. */
    val client: String,
    val ip: String,
    val enabled: Boolean,
    val label: String,
    val tone: Tone,
    /** A server OpsDesk looks after through this VPN connection. */
    val managed: Boolean,
)

object Parse {
    /** network.summary */
    fun vpn(result: JSONObject): VpnStatus {
        val vpn = result.getJSONObject("network").getJSONObject("vpn")
        val state = vpn.getJSONObject("state")
        return VpnStatus(
            label = state.getString("label"),
            tone = Tone.of(state.optString("tone")),
            detail = state.optString("detail"),
            online = vpn.optInt("peers_online"),
            total = vpn.optInt("peers_total"),
        )
    }

    /** devices.list: only the devices with a VPN connection, since only those can be switched. */
    fun devices(result: JSONObject): List<Device> {
        val list = result.getJSONArray("devices")
        return (0 until list.length()).mapNotNull { i ->
            val d = list.getJSONObject(i)
            val vpn = d.optJSONObject("vpn") ?: return@mapNotNull null
            val state = d.getJSONObject("state")
            val enabled = vpn.getBoolean("enabled")
            Device(
                id = d.getString("id"),
                name = d.getString("name"),
                client = vpn.getString("name"),
                ip = vpn.optString("ip"),
                enabled = enabled,
                // A managed server's state is about its health; switched off matters more here.
                label = if (enabled) state.getString("label") else "Turned off",
                tone = if (enabled) Tone.of(state.optString("tone")) else Tone.IDLE,
                managed = d.optBoolean("managed"),
            )
        }.sortedBy { it.name.lowercase() }
    }
}
