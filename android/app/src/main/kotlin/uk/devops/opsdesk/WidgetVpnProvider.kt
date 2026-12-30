package uk.devops.opsdesk

import android.app.PendingIntent
import android.app.AlarmManager
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.util.SizeF
import android.view.View
import android.widget.RemoteViews
import androidx.core.content.ContextCompat
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** Home screen widget showing this phone's VPN state, switch, and (when wide) exit node. */
class WidgetVpnProvider : AppWidgetProvider() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!WidgetLogic.isAllowedProviderAction(intent.action)) return
        super.onReceive(context, intent)
    }

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        for (appWidgetId in appWidgetIds) {
            updateOne(context, appWidgetManager, appWidgetId)
        }
    }

    override fun onAppWidgetOptionsChanged(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetId: Int,
        newOptions: Bundle,
    ) {
        updateOne(context, appWidgetManager, appWidgetId)
    }

    override fun onDisabled(context: Context) {
        WidgetVpnProvider.cancelStatusLooks(context)
    }

    companion object {
        private const val REQUEST_OPEN_APP = 101
        private const val REQUEST_TOGGLE = 102
        private const val REQUEST_EXIT_PICKER = 103
        private const val SMALL_WIDTH_DP = 110f
        private const val MIN_HEIGHT_DP = 56f
        private const val REQUEST_STATUS_LOOK_BASE = 104

        /** Refreshes every placed VPN widget from the current state. Does nothing if none are placed. */
        fun updateAll(context: Context) {
            val manager = AppWidgetManager.getInstance(context)
            val ids = manager.getAppWidgetIds(ComponentName(context, WidgetVpnProvider::class.java))
            if (ids.isEmpty()) return
            for (appWidgetId in ids) {
                updateOne(context, manager, appWidgetId)
            }
        }

        /** Finite short-term checks after switching on; the app does not poll forever. */
        fun scheduleStatusLooks(context: Context) {
            cancelStatusLooks(context)
            val alarm = context.getSystemService(AlarmManager::class.java)
            for ((index, delayMs) in WidgetLogic.STATUS_LOOK_DELAYS_MS.withIndex()) {
                val intent = statusLookIntent(context)
                val pending = PendingIntent.getBroadcast(
                    context,
                    REQUEST_STATUS_LOOK_BASE + index,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                val triggerAt = SystemClock.elapsedRealtime() + delayMs
                alarm.setWindow(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    triggerAt,
                    5_000L,
                    pending,
                )
            }
        }

        fun cancelStatusLooks(context: Context) {
            val alarm = context.getSystemService(AlarmManager::class.java)
            for (index in WidgetLogic.STATUS_LOOK_DELAYS_MS.indices) {
                val intent = statusLookIntent(context)
                val pending = PendingIntent.getBroadcast(
                    context,
                    REQUEST_STATUS_LOOK_BASE + index,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                alarm.cancel(pending)
                pending.cancel()
            }
        }

        private fun statusLookIntent(context: Context): Intent =
            Intent(context, WidgetStatusLookReceiver::class.java).apply {
                action = WidgetLogic.ACTION_STATUS_LOOK
                `package` = context.packageName
            }

        private fun updateOne(context: Context, manager: AppWidgetManager, appWidgetId: Int) {
            val phone = context.app.vpn.phone.value
            val lastExit = PhonePrefs(context).lastExit(phone.client)
            val needsPermission = phone.client != null && !phone.on && context.app.vpn.needsPermission()
            val display = WidgetLogic.describe(
                phone = phone,
                lastExit = lastExit,
                needsPermission = needsPermission,
                nowMs = System.currentTimeMillis(),
                lockOn = Unlock.gate(context).on.value,
            )

            val views = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                RemoteViews(
                    mapOf(
                        SizeF(SMALL_WIDTH_DP, MIN_HEIGHT_DP) to buildViews(context, display, wide = false),
                        SizeF(WidgetLogic.WIDE_MIN_WIDTH_DP.toFloat(), MIN_HEIGHT_DP) to
                            buildViews(context, display, wide = true),
                    ),
                )
            } else {
                val options = manager.getAppWidgetOptions(appWidgetId)
                val minWidthDp = options.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, 0)
                buildViews(context, display, wide = WidgetLogic.isWide(minWidthDp))
            }
            manager.updateAppWidget(appWidgetId, views)
        }

        private fun buildViews(context: Context, display: WidgetDisplayState, wide: Boolean): RemoteViews {
            val layoutRes = if (wide) R.layout.widget_vpn_wide else R.layout.widget_vpn_small
            val views = RemoteViews(context.packageName, layoutRes)

            val dotRes = when (display.dot) {
                WidgetDot.OK -> R.drawable.widget_dot_on
                WidgetDot.WARN -> R.drawable.widget_dot_warn
                WidgetDot.BAD -> R.drawable.widget_dot_bad
                WidgetDot.IDLE -> R.drawable.widget_dot_off
            }
            val buttonBgRes = when {
                !display.buttonEnabled -> R.drawable.widget_button_disabled
                display.status == WidgetVpnStatus.ON ||
                    display.status == WidgetVpnStatus.CONNECTING ||
                    display.status == WidgetVpnStatus.NO_ANSWER -> R.drawable.widget_button_on
                else -> R.drawable.widget_button_off
            }
            val buttonFgRes = when {
                !display.buttonEnabled -> R.color.widget_button_disabled_fg
                display.status == WidgetVpnStatus.ON ||
                    display.status == WidgetVpnStatus.CONNECTING ||
                    display.status == WidgetVpnStatus.NO_ANSWER -> R.color.widget_button_on_fg
                else -> R.color.widget_button_off_fg
            }

            views.setTextViewText(R.id.widget_state, display.stateText)
            views.setTextViewCompoundDrawablesRelative(R.id.widget_state, dotRes, 0, 0, 0)
            views.setContentDescription(R.id.widget_state_area, display.statusDescription)

            views.setTextViewText(R.id.widget_button, display.buttonText)
            views.setBoolean(R.id.widget_button, "setEnabled", display.buttonEnabled)
            views.setInt(R.id.widget_button, "setBackgroundResource", buttonBgRes)
            views.setTextColor(R.id.widget_button, ContextCompat.getColor(context, buttonFgRes))
            views.setContentDescription(R.id.widget_button, display.buttonDescription)

            val openAppIntent = openAppPendingIntent(context)
            views.setOnClickPendingIntent(R.id.widget_state_area, openAppIntent)
            views.setOnClickPendingIntent(
                R.id.widget_button,
                if (display.opensAppOnButton) openAppIntent else togglePendingIntent(context),
            )

            if (wide) {
                val visibility = if (display.showExitRow) View.VISIBLE else View.GONE
                views.setViewVisibility(R.id.widget_divider, visibility)
                views.setViewVisibility(R.id.widget_exit_row, visibility)
                if (display.showExitRow) {
                    views.setTextViewText(R.id.widget_exit_row, display.exitText)
                    views.setContentDescription(R.id.widget_exit_row, display.exitDescription)
                    views.setOnClickPendingIntent(R.id.widget_exit_row, exitPickerPendingIntent(context))
                }
            }
            return views
        }

        private fun openAppPendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, MainActivity::class.java).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP,
                )
            }
            return PendingIntent.getActivity(
                context,
                REQUEST_OPEN_APP,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

        private fun togglePendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, WidgetActionReceiver::class.java).apply {
                action = WidgetLogic.ACTION_TOGGLE
                `package` = context.packageName
            }
            return PendingIntent.getBroadcast(
                context,
                REQUEST_TOGGLE,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

        private fun exitPickerPendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, WidgetExitActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
            return PendingIntent.getActivity(
                context,
                REQUEST_EXIT_PICKER,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
    }
}

/**
 * Non-exported receiver for the widget's toggle button so other apps cannot spoof toggle broadcasts
 * against the exported [WidgetVpnProvider].
 */
class WidgetActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!WidgetLogic.isAllowedToggleAction(intent.action)) return
        val vpn = context.app.vpn
        val phone = vpn.phone.value
        when {
            phone.busy -> Unit
            UnlockRules.opensApp(phone, vpn.needsPermission(), Unlock.gate(context).on.value) -> {
                // Android can refuse to open the app from here: drawn again, the button opens it itself.
                WidgetVpnProvider.updateAll(context)
                openApp(context)
            }
            else -> {
                // Until this is finished Android keeps the app going.
                val pending = goAsync()
                context.app.scope.launch {
                    try {
                        withTimeoutOrNull(WAIT_MS) { vpn.switch(!phone.on).join() }
                    } finally {
                        pending.finish()
                    }
                }
            }
        }
    }

    private companion object {
        const val WAIT_MS = 9_000L // Android allows 10 seconds
    }

    private fun openApp(context: Context) {
        val intent = Intent(context, MainActivity::class.java).apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            )
        }
        try {
            context.startActivity(intent)
        } catch (_: ActivityNotFoundException) {
            // App launcher unavailable.
        } catch (_: SecurityException) {
            // Blocked by the system.
        }
    }
}

class WidgetStatusLookReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!WidgetLogic.isAllowedStatusLookAction(intent.action)) return
        val vpn = context.app.vpn
        vpn.look()
        WidgetVpnProvider.updateAll(context)
    }
}
