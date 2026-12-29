package uk.devops.opsdesk

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable

/** For the widget: the list of the page in a window of its own. */
@Composable
internal fun ExitPickerDialog(
    options: List<ExitOption>,
    busy: Boolean,
    error: String?,
    onSelect: (ExitOption) -> Unit,
    onClose: () -> Unit,
    canClose: Boolean = !busy,
) = OwnWindow(
    "Exit node",
    { if (canClose) onClose() },
    buttons = {
        Presses { side -> Press(if (canClose) "Close" else "One moment…", onClose, side, busy = !canClose) }
    },
) {
    Quiet("Choose where this phone's internet traffic leaves. Your home network stays reachable either way.")
    if (error != null) Notice(Tone.BAD, "Not done", error)
    if (options.isEmpty()) {
        Quiet(if (busy) "Checking exit nodes…" else "No exit nodes available.")
    } else {
        ExitRows(ParityLogic.exitRows(options, TrafficMode.UNKNOWN), !busy, onSelect)
    }
}

@Composable
internal fun AboutDialog(onClose: () -> Unit) = OwnWindow(
    "About OpsDesk VPN",
    onClose,
    buttons = { Presses { side -> Press("Close", onClose, side) } },
) {
    Text("Version ${BuildConfig.VERSION_NAME}", style = Words.name)
    Text(
        "This app connects this phone to your OpsDesk server over WireGuard. It keeps only the server's address and certificate, your " +
            "name there and this phone's VPN settings. Those are encrypted in the phone's keystore and left out of backups. Your password is not kept.",
        style = Words.text,
    )
    Quiet("\"WireGuard\" is a registered trademark of Jason A. Donenfeld. This app uses WireGuard; it is not made or approved by the WireGuard project.")
}
