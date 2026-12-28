package uk.devops.opsdesk

import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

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
internal fun PhoneSetupDialog(
    api: Api?,
    vpn: Vpn,
    currentClient: String?,
    onPickFile: () -> Unit,
    onDone: (String) -> Unit,
    onClose: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var name by rememberSaveable { mutableStateOf(Vpn.clientName(Build.MODEL)) }
    var allTraffic by rememberSaveable { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    /** Null while they are read, and when that did not work: then [unread] says why. */
    var devices by remember { mutableStateOf<List<Device>?>(null) }
    var unread by remember { mutableStateOf<String?>(null) }
    var round by remember { mutableIntStateOf(0) }
    var confirmTakeOver by remember { mutableStateOf<Device?>(null) }
    var more by rememberSaveable { mutableStateOf(false) }

    /** Made on the server, while its settings did not arrive: the next press must not make it again. */
    var made by remember { mutableStateOf<Pair<String, Boolean>?>(null) }

    LaunchedEffect(api, round) {
        if (api == null) return@LaunchedEffect
        devices = null
        unread = null
        withContext(Dispatchers.IO) {
            try {
                devices = api.devices()
            } catch (e: ApiError) {
                unread = e.message ?: "The devices could not be read."
            }
        }
    }

    val addDevice = {
        val clean = name.trim()
        if (api != null && clean.isNotEmpty() && !busy) {
            busy = true
            error = null
            scope.launch {
                val err = withContext(Dispatchers.IO) {
                    try {
                        val wanted = clean to allTraffic
                        if (made != wanted) api.add(clean, wanted.second)
                        made = wanted
                        val cfg = api.settings(clean)
                        vpn.setUp(clean, cfg)
                        null
                    } catch (e: ApiError) {
                        e.message ?: "Could not add this phone."
                    }
                }
                busy = false
                if (err == null) {
                    onDone("Set up $clean on this phone.")
                } else {
                    error = err
                    round++ // the device may be there now, even when the answer did not arrive
                }
            }
        }
    }

    val takeOver: (Device) -> Unit = { d ->
        if (api != null && !busy) {
            busy = true
            error = null
            scope.launch {
                val err = withContext(Dispatchers.IO) {
                    try {
                        val cfg = api.settings(d.client)
                        vpn.setUp(d.client, cfg)
                        null
                    } catch (e: ApiError) {
                        e.message ?: "Could not load ${d.name}."
                    }
                }
                busy = false
                if (err == null) onDone("Now using ${d.name} on this phone.") else error = err
            }
        }
    }

    OwnWindow(
        if (currentClient == null) "Use this app for the VPN" else "Set up the VPN again",
        { if (!busy) onClose() },
        buttons = {
            // Here and not in the text above it, so that what went wrong is seen wherever that is scrolled to.
            error?.let { Notice(Tone.BAD, "Not done", it) }
            Presses { side ->
                Press("Cancel", onClose, side, enabled = !busy)
                if (api != null) {
                    Press(if (busy) "One moment…" else "Add this phone", addDevice, side, PressKind.MAIN, enabled = name.isNotBlank(), busy = busy)
                }
            }
        },
    ) {
        if (api == null) {
            Text("Sign in to add this phone as a new device or pick one from the server. You can still import a WireGuard file now.", style = Words.text)
        } else {
            Text("Add this phone to the server as a new device.", style = Words.text)
            Field("Device name", name, { name = it.take(15) }, NAME_KEYS, enabled = !busy, onDone = addDevice)
            Column(Modifier.selectableGroup()) {
                TrafficChoice(
                    title = "All traffic",
                    subtitle = "Everything goes through the VPN, also on other people's Wi-Fi.",
                    selected = allTraffic,
                    enabled = !busy,
                    onClick = { allTraffic = true },
                )
                TrafficChoice(
                    title = "Only my other devices",
                    subtitle = "Websites still see this phone's normal address.",
                    selected = !allTraffic,
                    enabled = !busy,
                    onClick = { allTraffic = false },
                )
            }

            HorizontalDivider()
            if (more) Text("Or take over an existing device", Modifier.semantics { heading() }, style = Words.card)
            val found = devices
            val why = unread
            when {
                !more -> Press("More", { more = true }, kind = PressKind.LINK)
                why != null -> {
                    Quiet(why, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
                    Press("Try again", { round++ }, enabled = !busy, small = true)
                }
                found == null -> Quiet("Reading the devices…")
                found.isEmpty() -> Quiet("No other VPN devices on the server.")
                else -> Column {
                    found.forEach { d -> OpenRow(d.name, d.ip, "", { if (!busy) confirmTakeOver = d }) }
                }
            }
        }

        HorizontalDivider()
        Press("Import a WireGuard file", onPickFile, Modifier.fillMaxWidth(), enabled = !busy)
    }

    confirmTakeOver?.let { d ->
        Ask(
            title = "Use ${d.name} on this phone?",
            text = "One device works in one place at a time. If it is also in the WireGuard app or on another device, turn it off there.",
            yes = "Use it",
            onYes = {
                confirmTakeOver = null
                takeOver(d)
            },
            onClose = { confirmTakeOver = null },
        )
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
        "This app connects this phone to your OpsDesk server over WireGuard. It keeps only the server address, the accepted " +
            "certificate fingerprint, your session cookie and this phone's VPN settings. The last two are encrypted in the " +
            "phone's keystore and left out of backups.",
        style = Words.text,
    )
    Quiet("\"WireGuard\" is a registered trademark of Jason A. Donenfeld. This app uses WireGuard; it is not made or approved by the WireGuard project.")
}

@Composable
private fun TrafficChoice(
    title: String,
    subtitle: String,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) = Row(
    Modifier
        .fillMaxWidth()
        .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
        .heightIn(min = 48.dp)
        .padding(vertical = 6.dp),
    Arrangement.spacedBy(12.dp),
    Alignment.CenterVertically,
) {
    RadioMark(selected)
    Column(Modifier.weight(1f)) {
        Text(title, style = Words.name)
        Quiet(subtitle)
    }
}
