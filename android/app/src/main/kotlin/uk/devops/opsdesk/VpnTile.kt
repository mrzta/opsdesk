package uk.devops.opsdesk

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/** The switch for this phone's VPN in Android's Quick Settings. */
class VpnTile : TileService() {
    private var listening: Job? = null

    override fun onStartListening() {
        listening?.cancel()
        listening = app.scope.launch {
            app.vpn.look() // nobody may have asked for hours whether the server still answers
            app.vpn.phone.collect(::show)
        }
    }

    override fun onStopListening() {
        listening?.cancel()
        listening = null
    }

    override fun onClick() {
        val phone = app.vpn.phone.value
        when {
            phone.busy -> Unit
            UnlockRules.opensApp(phone, app.vpn.needsPermission(), Unlock.gate(this).on.value) -> open()
            else -> app.vpn.switch(!phone.on)
        }
    }

    private fun show(phone: PhoneVpn) {
        val tile = qsTile ?: return
        tile.state = if (phone.on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                phone.client == null -> "Not set up"
                phone.busy -> "One moment"
                phone.error != null -> "Problem"
                phone.on && phone.answered -> "Connected"
                phone.on && phone.held -> "Connecting"
                phone.on && phone.lastHandshakeMs > 0L -> "No answer"
                phone.on && phone.connectedSinceMs > 0L &&
                    (System.currentTimeMillis() - phone.connectedSinceMs) >= WidgetLogic.NO_ANSWER_AFTER_MS -> "No answer"
                phone.on -> "Connecting"
                else -> "Off"
            }
        }
        tile.updateTile()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated") // the only way before Android 14
    private fun open() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
