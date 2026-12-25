package uk.devops.opsdesk

import android.content.Context
import androidx.core.content.edit

/**
 * Small non-secret preferences owned by "This phone" and notifications.
 * Secrets, cookies and WireGuard settings never go here: those stay in [SessionStore].
 */
class PhonePrefs(context: Context) {
    private val prefs = context.getSharedPreferences("phone", Context.MODE_PRIVATE)

    var notificationPermissionAsked: Boolean
        get() = prefs.getBoolean("notif_asked", false)
        set(value) = prefs.edit { putBoolean("notif_asked", value) }

    var connectedSinceMs: Long
        get() = prefs.getLong("connected_since_ms", 0L)
        set(value) = prefs.edit { putLong("connected_since_ms", value) }

    /** Android Auto stays outside the VPN, or it can't reach the car. */
    var carOutside: Boolean
        get() = prefs.getBoolean("car_outside", true)
        set(value) = prefs.edit(commit = true) { putBoolean("car_outside", value) }

    /** The app opens with a fingerprint or face. Off until chosen. */
    var unlock: Boolean
        get() = prefs.getBoolean("unlock", false)
        set(value) = prefs.edit(commit = true) { putBoolean("unlock", value) }

    /** The question after a sign-in has been answered: for the lock once, for a passkey once for each server. */
    var unlockAsked: Boolean
        get() = prefs.getBoolean("unlock_asked", false)
        set(value) = prefs.edit { putBoolean("unlock_asked", value) }

    var passkeyAsked: String?
        get() = prefs.getString("passkey_asked", null)
        set(value) = prefs.edit { putString("passkey_asked", value) }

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
