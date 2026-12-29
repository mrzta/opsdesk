package uk.devops.opsdesk

import androidx.compose.runtime.Composable

/** Actions outside the WebView that belong to Android, rather than the server screens. */
object PhoneMoreLogic {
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
        ).joinToString("\n", transform = ::safeDiagnosticText)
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
