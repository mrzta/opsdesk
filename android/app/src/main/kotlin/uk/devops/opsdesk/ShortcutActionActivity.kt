package uk.devops.opsdesk

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Bundle

/**
 * Private one-action launcher trampoline for Connect and Disconnect.
 * It is not exported, and it accepts no fields or addresses.
 */
class ShortcutActionActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!ShortcutLogic.isAllowedToggleAction(intent?.action)) {
            finish()
            return
        }
        val vpn = app.vpn
        val phone = vpn.phone.value
        when {
            phone.busy -> Unit
            phone.client == null || (!phone.on && vpn.needsPermission()) -> openApp()
            else -> {
                vpn.switch(!phone.on)
                WidgetVpnProvider.updateAll(this)
            }
        }
        finish()
    }

    private fun openApp() {
        try {
            startActivity(ShortcutLogic.mainIntent(this, ShortcutLogic.PLACE_PHONE))
        } catch (_: ActivityNotFoundException) {
            // The app entry could not be opened.
        } catch (_: SecurityException) {
            // A system policy blocked the app entry.
        }
    }
}
