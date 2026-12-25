package uk.devops.opsdesk

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

/** Android notifications for what the screens report. [show] with the same id replaces the earlier one. */
class Notes(private val context: Context) {
    private val manager = NotificationManagerCompat.from(context)

    init {
        createChannels()
    }

    fun show(id: String, title: String, body: String, place: String, urgent: Boolean) {
        if (id.isBlank()) return
        createChannels()
        val channelId = if (urgent) CHANNEL_URGENT else CHANNEL_OTHER
        val noteId = PhoneLogic.notificationId(id)
        val cleanTitle = title.trim().ifEmpty { "OpsDesk VPN" }.take(120)
        val cleanBody = body.trim().take(500)
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(PLACE, PhoneLogic.safePlace(place))
        }
        val pending = PendingIntent.getActivity(
            context,
            notificationPendingIntentRequestCode(noteId),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        // Lock-screen text is kept generic so alert details are hidden until unlocked.
        val publicVersion = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle("OpsDesk VPN")
            .setContentText(if (urgent) "Urgent alert. Unlock to view." else "New update. Unlock to view.")
            .build()
        val notification = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle(cleanTitle)
            .setContentText(cleanBody)
            .setStyle(NotificationCompat.BigTextStyle().bigText(cleanBody))
            .setPriority(if (urgent) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(if (urgent) NotificationCompat.CATEGORY_ERROR else NotificationCompat.CATEGORY_STATUS)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .setAutoCancel(true)
            .setShowWhen(true)
            .setContentIntent(pending)
            .addAction(
                R.drawable.ic_tile,
                "Mute 1 hour",
                mutePendingIntent(noteId, PhoneMoreLogic.ACTION_MUTE_HOUR),
            )
            .addAction(
                R.drawable.ic_tile,
                "Mute until tomorrow",
                mutePendingIntent(noteId, PhoneMoreLogic.ACTION_MUTE_TOMORROW),
            )
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        if (!manager.areNotificationsEnabled()) return
        try {
            manager.notify(noteId, notification)
        } catch (_: SecurityException) {
            // Permission was revoked between the check and posting.
        }
    }

    fun remove(id: String) {
        if (id.isBlank()) return
        manager.cancel(PhoneLogic.notificationId(id))
    }

    fun hasPermission(): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!granted) return false
        }
        return manager.areNotificationsEnabled()
    }

    private fun createChannels() {
        val system = context.getSystemService(NotificationManager::class.java) ?: return
        val urgent = NotificationChannel(
            CHANNEL_URGENT,
            "Urgent alerts",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Problems that need attention right away."
            lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
        }
        val other = NotificationChannel(
            CHANNEL_OTHER,
            "Other updates",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "Changes and status updates from OpsDesk."
            lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
        }
        system.createNotificationChannel(urgent)
        system.createNotificationChannel(other)
    }

    private fun mutePendingIntent(noteId: Int, action: String): PendingIntent {
        val intent = Intent(context, PhoneMoreNotificationReceiver::class.java).setAction(action)
        val request = 0x5000_0000 or (
            (notificationPendingIntentRequestCode(noteId) xor action.hashCode()) and 0x0FFF_FFFF
        )
        return PendingIntent.getBroadcast(
            context,
            request,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    companion object {
        /** Extra on the intent that opens [MainActivity] from a notification: "#/" or "#/m/<device id>". */
        const val PLACE = "place"
        const val CHANNEL_URGENT = "urgent"
        const val CHANNEL_OTHER = "other"

        private fun notificationPendingIntentRequestCode(noteId: Int): Int =
            0x4000_0000 or (noteId and 0x3FFF_FFFF)
    }
}
