package uk.devops.opsdesk

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.compose.runtime.Composable
import java.net.URL
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import org.json.JSONException
import org.json.JSONObject

/** Actions outside the WebView that belong to Android, rather than the server screens. */
object PhoneMoreLogic {
    fun isAllowedNotificationAction(action: String?): Boolean =
        action == ACTION_MUTE_HOUR || action == ACTION_MUTE_TOMORROW || action == ACTION_UNMUTE

    fun safeDiagnosticText(raw: String): String =
        raw
            .replace(Regex("(?i)(privatekey|cookie|password|token|authorization)\\s*[=:]\\s*[^\\s,]+"), "$1=[hidden]")
            .replace(Regex("[\\u0000-\\u001F\\u007F]+"), " ")
            .take(4000)

    fun diagnostics(
        version: String,
        model: String,
        android: Int,
        address: String?,
        certificatePinned: Boolean,
        vpnClient: String?,
        vpnWanted: Boolean,
        vpnOn: Boolean,
        answered: Boolean,
        alwaysOn: Boolean?,
        lockdown: Boolean?,
        updateAvailable: String?,
        notificationsGranted: Boolean,
    ): String {
        return listOf(
            "OpsDesk VPN $version",
            "Phone: ${safeDiagnosticText(model)}",
            "Android SDK: $android",
            "Server: ${address ?: "not set"}",
            "Certificate: ${if (certificatePinned) "pinned" else "checked by Android"}",
            "VPN client: ${vpnClient ?: "not set"}",
            "VPN wanted: $vpnWanted",
            "VPN tunnel: ${if (vpnOn) "on" else "off"}",
            "VPN server answered: $answered",
            "Always-on VPN: ${alwaysOn?.let { if (it) "on" else "off" } ?: "not known"}",
            "Block connections without VPN: ${lockdown?.let { if (it) "on" else "off" } ?: "not known"}",
            "Update: ${updateAvailable ?: "none known"}",
            "Notifications: ${if (notificationsGranted) "allowed" else "not allowed"}",
        ).joinToString("\n", transform = ::safeDiagnosticText)
    }

    const val ACTION_MUTE_HOUR = "uk.devops.opsdesk.NOTIFICATION_MUTE_HOUR"
    const val ACTION_MUTE_TOMORROW = "uk.devops.opsdesk.NOTIFICATION_MUTE_TOMORROW"
    const val ACTION_UNMUTE = "uk.devops.opsdesk.NOTIFICATION_UNMUTE"
}

/** Reads the name of whoever is signed in, from the same `/api/v1/session` the screens use. */
internal object AccountLogic {
    /** The name in an answer of `/api/v1/session`, or null for no sign-in and an unreadable answer. */
    fun userFrom(body: String): String? = try {
        val raw = JSONObject(body).optJSONObject("result")?.opt("user") as? String
        raw?.let { ParityLogic.clean(it, 100) }?.takeIf { it.isNotEmpty() && it != "internal" }
    } catch (_: JSONException) {
        null
    }

    /** Null when signed out, on another origin, or when the answer cannot be read. */
    fun user(address: String?, pin: String?, cookie: String?): String? {
        if (address == null || cookie == null) return null
        val conn = try {
            (URL("$address/api/v1/session").openConnection() as HttpsURLConnection).apply {
                instanceFollowRedirects = false
                useCaches = false
                connectTimeout = Api.TIMEOUT_MS
                readTimeout = Api.TIMEOUT_MS
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "OpsDesk VPN for Android")
                setRequestProperty("Cookie", "${Api.COOKIE}=$cookie")
                if (pin != null) {
                    sslSocketFactory = Tls.pinnedFactory(pin)
                    setHostnameVerifier { _, session ->
                        (session.peerCertificates.firstOrNull() as? X509Certificate)?.let { Tls.fingerprint(it) == pin } == true
                    }
                }
            }
        } catch (_: Exception) {
            return null
        }
        return try {
            if (conn.responseCode != 200) return null
            val body = conn.inputStream.use { it.bufferedReader(Charsets.UTF_8).readText() }
            userFrom(body)
        } catch (_: Exception) {
            null
        } finally {
            conn.disconnect()
        }
    }
}

/** Handles notification buttons only; no external app may ask it to change VPN or server state. */
class PhoneMoreNotificationReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!PhoneMoreLogic.isAllowedNotificationAction(intent.action)) return
        val watch = context.app.watch
        when (intent.action) {
            PhoneMoreLogic.ACTION_MUTE_HOUR -> watch.mute(tomorrow = false)
            PhoneMoreLogic.ACTION_MUTE_TOMORROW -> watch.mute(tomorrow = true)
            PhoneMoreLogic.ACTION_UNMUTE -> watch.unmute()
        }
    }
}

/** What to pass on when something is wrong. It holds no key, cookie or password. */
@Composable
fun PhoneMoreCard(onCopy: () -> Unit, onShare: () -> Unit) = Group("Diagnostics", quiet = true) {
    Quiet("The state of the app and the VPN as text, without keys or passwords.")
    Presses { side ->
        Press("Copy", onCopy, side, small = true)
        Press("Share", onShare, side, small = true)
    }
}
