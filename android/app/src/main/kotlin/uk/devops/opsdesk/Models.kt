package uk.devops.opsdesk

import org.json.JSONObject

/** How a state should look. */
enum class Tone { OK, WARN, BAD, WAIT, IDLE }

/** A device of the VPN. */
data class Device(
    val name: String,
    /** Its own name on the server: the key for its settings. */
    val client: String,
    val ip: String,
)

object Parse {
    /** clients.list */
    fun devices(result: JSONObject): List<Device> {
        val list = result.getJSONArray("clients")
        return (0 until list.length()).map { i ->
            val c = list.getJSONObject(i)
            val name = c.getString("name")
            Device(c.optString("display").ifEmpty { name }, name, c.optString("ip"))
        }.sortedWith(compareBy<Device>({ it.client == FIRST_DEVICE }, { it.name.lowercase() })) // that one is in use: never the first to take over
    }

    /** The PC that a new server's link was made for (internal/container/first_device.go). */
    private const val FIRST_DEVICE = "first-device"
}
