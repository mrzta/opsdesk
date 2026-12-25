package uk.devops.opsdesk

import android.content.Context
import android.content.Intent

/** Fixed rules for the launcher shortcuts and their app-owned toggle action. */
object ShortcutLogic {
    const val ACTION_TOGGLE = "uk.devops.opsdesk.SHORTCUT_TOGGLE"
    const val EXTRA_PLACE = "opsdesk_shortcut_place"
    const val PLACE_ALERTS = "#/"
    const val PLACE_PHONE = "phone"
    const val PLACE_EXIT = "exit"

    fun vpnLabel(phone: PhoneVpn): String = when {
        phone.busy && phone.on -> "Disconnect"
        phone.busy -> "Connecting"
        phone.on -> "Disconnect"
        else -> "Connect"
    }

    fun vpnDescription(phone: PhoneVpn): String = when {
        phone.busy && phone.on -> "VPN is turning off."
        phone.busy -> "VPN is connecting."
        phone.on -> "VPN is connected."
        else -> "VPN is off."
    }

    fun isAllowedToggleAction(action: String?): Boolean = action == ACTION_TOGGLE

    fun mainIntent(context: Context, place: String): Intent =
        Intent(context, MainActivity::class.java).apply {
            action = Intent.ACTION_VIEW // Android refuses a shortcut without one
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            )
            putExtra(EXTRA_PLACE, place)
        }
}
