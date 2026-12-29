package uk.devops.opsdesk

import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization

/** Holds a parsed WireGuard .conf file while the user confirms its name. */
internal data class PendingImport(
    val suggestedName: String,
    val settings: String,
    val summary: ConfigSummary,
)

private val NAME_KEYS = KeyboardOptions(
    capitalization = KeyboardCapitalization.None,
    autoCorrectEnabled = false,
    imeAction = ImeAction.Done,
)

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
internal fun ImportConfirmDialog(
    pending: PendingImport,
    replacing: String?,
    onConfirm: (String) -> Unit,
    onClose: () -> Unit,
) {
    var name by rememberSaveable(pending.suggestedName) { mutableStateOf(pending.suggestedName) }
    val use = { if (name.isNotBlank()) onConfirm(PhoneLogic.validateImportName(name, pending.suggestedName)) }
    OwnWindow(
        "Import a WireGuard file",
        onClose,
        buttons = {
            Presses { side ->
                Press("Cancel", onClose, side)
                Press("Use this file", use, side, PressKind.MAIN, enabled = name.isNotBlank())
            }
        },
    ) {
        Text(
            if (replacing != null) "This replaces $replacing on this phone." else "This sets up the VPN on this phone using the file you chose.",
            style = Words.text,
        )
        Field("Device name", name, { name = it.take(15) }, NAME_KEYS, onDone = use)
        KeyValue("Traffic", pending.summary.trafficLabel)
        if (pending.summary.traffic == TrafficMode.SPLIT) Quiet("Websites still see this phone's normal address.")
        if (pending.summary.dnsServers.isNotEmpty()) KeyValue("DNS", pending.summary.dnsServers.joinToString(", "))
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
