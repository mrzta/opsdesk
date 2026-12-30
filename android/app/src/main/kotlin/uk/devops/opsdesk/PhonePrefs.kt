package uk.devops.opsdesk

import android.content.Context
import androidx.core.content.edit

/**
 * Small non-secret preferences owned by "This phone".
 * Secrets and WireGuard settings never go here: those stay in [SessionStore].
 */
class PhonePrefs(context: Context) {
    private val prefs = context.getSharedPreferences("phone", Context.MODE_PRIVATE)

    var connectedSinceMs: Long
        get() = prefs.getLong("connected_since_ms", 0L)
        set(value) = prefs.edit { putLong("connected_since_ms", value) }

    /** Android Auto stays outside the VPN, or it can't reach the car. */
    var carOutside: Boolean
        get() = prefs.getBoolean("car_outside", true)
        set(value) = prefs.edit(commit = true) { putBoolean("car_outside", value) }

    /** Android blocks connections without VPN, when it told that the last time; null before that. */
    var blocks: Boolean?
        get() = if (prefs.contains("blocks")) prefs.getBoolean("blocks", false) else null
        set(value) = prefs.edit { if (value == null) remove("blocks") else putBoolean("blocks", value) }

    /** The app opens with a fingerprint or face. Off until chosen. */
    var unlock: Boolean
        get() = prefs.getBoolean("unlock", false)
        set(value) = prefs.edit(commit = true) { putBoolean("unlock", value) }

    fun lastExit(client: String?): String? {
        if (client.isNullOrBlank()) return null
        return prefs.getString("exit_for_$client", null)
    }

    fun saveLastExit(client: String?, node: String) {
        if (client.isNullOrBlank()) return
        prefs.edit { putString("exit_for_$client", node) }
    }

    fun clearExit(client: String?) {
        if (client.isNullOrBlank()) return
        prefs.edit { remove("exit_for_$client") }
    }
}

/** The options of "This phone". */
class ParityPrefs(context: Context) {
    private val prefs = context.getSharedPreferences("parity", Context.MODE_PRIVATE)

    /** "Install updates by itself": on unless it was switched off, as on Windows. */
    var autoUpdate: Boolean
        get() = prefs.getBoolean("auto_update", true)
        set(value) = prefs.edit { putBoolean("auto_update", value) }
}
