package uk.devops.opsdesk

import android.content.Context
import android.content.Intent
import android.content.pm.ShortcutInfo
import android.content.pm.ShortcutManager
import android.graphics.drawable.Icon
import androidx.annotation.WorkerThread

/** The menu of the app icon, as the tray menu on Windows. */
object Shortcuts {
    @WorkerThread
    fun update(context: Context) {
        val phone = context.app.vpn.phone.value
        val manager = context.getSystemService(ShortcutManager::class.java) ?: return
        val toggle = ShortcutInfo.Builder(context, "vpn")
            .setShortLabel(ShortcutLogic.vpnLabel(phone))
            .setLongLabel(ShortcutLogic.vpnDescription(phone))
            .setIcon(Icon.createWithResource(context, R.drawable.shortcut_vpn))
            .setIntent(Intent(context, ShortcutActionActivity::class.java).apply {
                action = ShortcutLogic.ACTION_TOGGLE
            })
            .build()
        val exit = ShortcutInfo.Builder(context, "exit")
            .setShortLabel("Exit node")
            .setIcon(Icon.createWithResource(context, R.drawable.shortcut_exit))
            .setIntent(ShortcutLogic.mainIntent(context, ShortcutLogic.PLACE_EXIT))
            .build()
        val alerts = ShortcutInfo.Builder(context, "alerts")
            .setShortLabel("Alerts")
            .setIcon(Icon.createWithResource(context, R.drawable.shortcut_alerts))
            .setIntent(ShortcutLogic.mainIntent(context, ShortcutLogic.PLACE_ALERTS))
            .build()
        val phoneShortcut = ShortcutInfo.Builder(context, "phone")
            .setShortLabel("VPN")
            .setIcon(Icon.createWithResource(context, R.drawable.shortcut_phone))
            .setIntent(ShortcutLogic.mainIntent(context, ShortcutLogic.PLACE_PHONE))
            .build()
        try {
            manager.setDynamicShortcuts(listOf(toggle, exit, alerts, phoneShortcut))
        } catch (_: IllegalArgumentException) {
            // A launcher without shortcuts: the app works without them.
        } catch (_: SecurityException) {
            // The launcher may reject the update.
        }
    }
}
