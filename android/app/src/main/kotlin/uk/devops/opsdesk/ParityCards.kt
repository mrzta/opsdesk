package uk.devops.opsdesk

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import java.time.ZoneId

// ---------------------------------------------------------------- the parts, as in desktop/internal/window/app.css

/** Large letters: what stands side by side goes below each other. */
@Composable
internal fun largeText(): Boolean = LocalDensity.current.fontScale > 1.3f

/** The icons of the Windows app's own pages. */
internal object Signs {
    private const val SHIELD = "M12 3l7 3v5c0 4.4-2.9 8.4-7 10-4.1-1.6-7-5.6-7-10V6l7-3z"

    val shield = sign(SHIELD)
    val safe = sign(SHIELD, "M8.7 12.2l2.2 2.2 4.4-4.6")
    val alert = sign(SHIELD, "M12 8v4.5", "M12 15.6h.01")
    val next = sign("M9 5.3l6.7 6.7L9 18.7")
    val back = sign("M15 5.3L8.3 12l6.7 6.7")
    val power = sign("M12 3v9", "M18.4 6.6a9 9 0 1 1-12.8 0")
    val settings = sign("M4 7h9", "M17 7h3", "M15 5v4", "M4 17h3", "M11 17h9", "M9 15v4")
    val close = sign("M6 6l12 12", "M18 6L6 18")
    val check = sign("M5 12.5l4.5 4.5L19 7.5")
    val warning = sign("M12 4L2.8 20h18.4L12 4z", "M12 10v4.5", "M12 17.3h.01")

    private fun sign(vararg paths: String): ImageVector {
        val drawing = ImageVector.Builder(
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        )
        for (path in paths) {
            drawing.addPath(
                pathData = addPathNodes(path),
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            )
        }
        return drawing.build()
    }
}

internal enum class PressKind { MAIN, PLAIN, DANGER, LINK }

/** A button. While [busy] it keeps its place and the focus, but does nothing. */
@Composable
internal fun Press(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    kind: PressKind = PressKind.PLAIN,
    enabled: Boolean = true,
    busy: Boolean = false,
    small: Boolean = false,
) {
    val colours = MaterialTheme.colorScheme
    val back = when (kind) {
        PressKind.MAIN -> colours.primary
        PressKind.PLAIN, PressKind.DANGER -> colours.surfaceVariant
        PressKind.LINK -> Color.Transparent
    }
    val ink = when (kind) {
        PressKind.MAIN -> colours.onPrimary
        PressKind.PLAIN -> colours.onSurface
        PressKind.DANGER -> colours.error
        PressKind.LINK -> colours.secondary
    }
    Button(
        onClick = { if (!busy) onClick() },
        modifier = modifier.heightIn(min = 48.dp).alpha(if (!enabled) 0.55f else if (busy) 0.7f else 1f),
        enabled = enabled,
        shape = MaterialTheme.shapes.medium,
        colors = ButtonDefaults.buttonColors(
            containerColor = back,
            contentColor = ink,
            disabledContainerColor = back,
            disabledContentColor = ink,
        ),
        contentPadding = PaddingValues(horizontal = if (kind == PressKind.LINK) 4.dp else if (small) 10.dp else 16.dp, vertical = 8.dp),
    ) {
        val style = if (small || kind == PressKind.LINK) Words.small.copy(fontWeight = FontWeight.SemiBold) else Words.button
        Text(label, textAlign = TextAlign.Center, style = style)
    }
}

/** Buttons beside each other, or below each other with large letters. */
@Composable
internal fun Presses(content: @Composable (Modifier) -> Unit) {
    if (largeText()) {
        Column(Modifier.fillMaxWidth()) { content(Modifier.fillMaxWidth()) }
    } else {
        Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(8.dp)) { content(Modifier.weight(1f)) }
    }
}

@Composable
internal fun StatusDot(tone: Tone) = Box(Modifier.size(11.dp).background(toneColour(tone), CircleShape))

@Composable
internal fun Quiet(text: String, modifier: Modifier = Modifier, color: Color = MaterialTheme.colorScheme.onSurfaceVariant) =
    Text(text, modifier, color = color, style = Words.small)

/** A part of the page: no box, but space and one thin line. */
@Composable
internal fun Group(
    title: String,
    modifier: Modifier = Modifier,
    sub: String = "",
    quiet: Boolean = false,
    last: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) = Column(modifier.fillMaxWidth()) {
    Column(Modifier.fillMaxWidth().padding(bottom = 14.dp), Arrangement.spacedBy(9.dp)) {
        Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
            Text(
                title,
                Modifier.weight(1f).semantics { heading() },
                color = if (quiet) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
                style = if (quiet) Words.name else Words.card,
            )
            if (sub.isNotEmpty()) Quiet(sub)
        }
        content()
    }
    if (!last) HorizontalDivider()
}

/** A message above the page; [tone] null is only news. */
@Composable
internal fun Notice(tone: Tone?, title: String, text: String, button: String = "", onClick: () -> Unit = {}) {
    val ink = if (tone == null) MaterialTheme.colorScheme.onSurface else toneColour(tone)
    Surface(
        Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = if (tone == null) MaterialTheme.colorScheme.surfaceVariant else ink.copy(alpha = 0.1f),
        contentColor = MaterialTheme.colorScheme.onSurface,
    ) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 9.dp)) {
            Text(
                buildAnnotatedString {
                    withStyle(SpanStyle(color = ink, fontWeight = FontWeight.Bold)) { append(title) }
                    append("  ")
                    append(text)
                },
                Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                style = Words.small,
            )
            if (button.isNotEmpty()) Press(button, onClick, kind = PressKind.LINK)
        }
    }
}

/** A label with what it is now, and an explanation below. */
@Composable
internal fun SettingRow(label: String, note: String, state: String = "") = Column(
    Modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
    Arrangement.spacedBy(3.dp),
) {
    if (largeText()) {
        Text(label, style = Words.card)
        if (state.isNotEmpty()) Quiet(state)
    } else {
        Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp)) {
            Text(label, Modifier.weight(1f), style = Words.card)
            if (state.isNotEmpty()) Quiet(state, Modifier.widthIn(max = 160.dp))
        }
    }
    if (note.isNotEmpty()) Quiet(note)
}

/** A name and its value on one line. */
@Composable
internal fun KeyValue(label: String, value: String) {
    if (largeText()) {
        Column(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}) {
            Text(label, style = Words.name)
            Quiet(value)
        }
    } else {
        Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}, Arrangement.spacedBy(12.dp)) {
            Text(label, style = Words.name)
            Text(
                value,
                Modifier.weight(1f),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.End,
                style = Words.text,
            )
        }
    }
}

/** Up to three facts beside each other. */
@Composable
internal fun Facts(vararg facts: Pair<String, Fact>) {
    if (largeText()) {
        Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(9.dp)) { facts.forEach { FactCell(it.first, it.second, Modifier.fillMaxWidth()) } }
    } else {
        Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(10.dp)) { facts.forEach { FactCell(it.first, it.second, Modifier.weight(1f)) } }
    }
}

@Composable
private fun FactCell(label: String, fact: Fact, modifier: Modifier) = Column(
    modifier.semantics(mergeDescendants = true) {},
    Arrangement.spacedBy(2.dp),
) {
    Quiet(label)
    Text(fact.value, style = Words.card.copy(fontFeatureSettings = "tnum"))
    if (fact.sub.isNotEmpty()) Quiet(fact.sub)
}

/** A text field with its name above it. */
@Composable
internal fun Field(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    options: KeyboardOptions,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onDone: () -> Unit = {},
) = Column(modifier.fillMaxWidth(), Arrangement.spacedBy(4.dp)) {
    val colours = MaterialTheme.colorScheme
    // The field itself says its name to a screen reader.
    Text(label, Modifier.clearAndSetSemantics {}, color = colours.onSurfaceVariant, style = Words.small.copy(fontWeight = FontWeight.SemiBold))
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        modifier = Modifier.fillMaxWidth().semantics { contentDescription = label },
        enabled = enabled,
        textStyle = Words.input,
        singleLine = true,
        keyboardOptions = options,
        keyboardActions = KeyboardActions(onAny = { onDone() }),
        shape = MaterialTheme.shapes.small,
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = colours.surfaceDim,
            unfocusedContainerColor = colours.surfaceDim,
            disabledContainerColor = colours.surfaceDim,
            focusedBorderColor = colours.secondary,
            unfocusedBorderColor = colours.outline,
        ),
    )
}

/** A window over the page. Its text scrolls and its buttons stay in reach, also with large letters or on its side. */
@Composable
internal fun OwnWindow(
    title: String,
    onClose: () -> Unit,
    buttons: @Composable () -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) = Dialog(onClose, DialogProperties(usePlatformDefaultWidth = false)) {
    Surface(
        Modifier.safeDrawingPadding().padding(12.dp).widthIn(max = 460.dp).fillMaxWidth().semantics { paneTitle = title },
        shape = MaterialTheme.shapes.extraLarge,
        color = MaterialTheme.colorScheme.surfaceContainer,
        contentColor = MaterialTheme.colorScheme.onSurface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(Modifier.padding(16.dp), Arrangement.spacedBy(12.dp)) {
            Text(title, Modifier.semantics { heading() }, style = Words.window)
            Column(
                Modifier.weight(1f, fill = false).fillMaxWidth().verticalScroll(rememberScrollState()),
                Arrangement.spacedBy(10.dp),
                content = content,
            )
            buttons()
        }
    }
}

/** One question. [onClose] is a no; [onYes] has to take the window away itself. */
@Composable
internal fun Ask(title: String, text: String, yes: String, onYes: () -> Unit, onClose: () -> Unit, danger: Boolean = false) = OwnWindow(
    title,
    onClose,
    buttons = {
        Presses { side ->
            Press("Cancel", onClose, side)
            Press(yes, onYes, side, kind = if (danger) PressKind.DANGER else PressKind.MAIN)
        }
    },
) {
    Text(text, style = Words.text)
}

@Composable
internal fun RadioMark(on: Boolean) = Box(
    Modifier
        .size(18.dp)
        .border(2.dp, if (on) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.outline, CircleShape),
    Alignment.Center,
) {
    if (on) Box(Modifier.size(8.dp).background(MaterialTheme.colorScheme.secondary, CircleShape))
}

@Composable
private fun SwitchMark(on: Boolean) {
    val colours = MaterialTheme.colorScheme
    Box(
        Modifier
            .size(46.dp, 26.dp)
            .background(if (on) colours.secondary else colours.surfaceDim, CircleShape)
            .border(1.dp, if (on) colours.secondary else colours.outline, CircleShape)
            .padding(3.dp),
        if (on) Alignment.CenterEnd else Alignment.CenterStart,
    ) {
        Box(Modifier.size(20.dp).background(if (on) colours.onPrimary else colours.onSurfaceVariant, CircleShape))
    }
}

/** A setting that is on or off. */
@Composable
internal fun SwitchRow(label: String, note: String, on: Boolean, onChange: (Boolean) -> Unit) = Row(
    Modifier.fillMaxWidth().toggleable(on, role = Role.Switch, onValueChange = onChange).heightIn(min = 48.dp),
    Arrangement.spacedBy(12.dp),
    Alignment.CenterVertically,
) {
    Column(Modifier.weight(1f), Arrangement.spacedBy(3.dp)) {
        Text(label, style = Words.card)
        Quiet(note)
    }
    SwitchMark(on)
}

/** A line that opens something. */
@Composable
internal fun OpenRow(
    title: String,
    side: String,
    sub: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tone: Tone? = null,
    warning: String = "",
    warningTone: Tone = Tone.WARN,
) = Row(
    modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick).heightIn(min = 48.dp).padding(vertical = 6.dp),
    Arrangement.spacedBy(11.dp),
    Alignment.CenterVertically,
) {
    if (tone != null) StatusDot(tone)
    Column(Modifier.weight(1f)) {
        Text(title, style = Words.name)
        if (sub.isNotEmpty()) Quiet(sub)
        if (warning.isNotEmpty()) Quiet(warning, color = toneColour(warningTone))
        if (side.isNotEmpty() && largeText()) Quiet(side)
    }
    if (side.isNotEmpty() && !largeText()) Quiet(side)
    Icon(Signs.next, null, Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
}

// ---------------------------------------------------------------- the page

/** The top of "App and server": the server, the sign-in, and the passkey kept on this phone. */
@Composable
internal fun AccountGroup(
    address: String?,
    signedIn: Boolean,
    user: String?,
    passkey: String,
    passkeyButton: String?,
    onPasskey: (() -> Unit)?,
    onChangeServer: () -> Unit,
    onSignOut: () -> Unit,
) = Group("Account", quiet = true) {
    KeyValue("Address", address ?: "Not connected")
    if (address != null) {
        KeyValue(
            if (user != null) "Signed in as" else "Signed in",
            when {
                user != null -> user
                signedIn -> "Yes"
                else -> "No"
            },
        )
    }
    val serverLabel = if (address == null) "Connect to OpsDesk" else "Change server"
    val serverInPasskey = passkeyButton == "Connect to OpsDesk" || passkeyButton == "Change server"
    if (!serverInPasskey || signedIn) {
        Presses { side ->
            if (!serverInPasskey) Press(serverLabel, onChangeServer, side, small = true)
            if (signedIn) Press("Sign out", onSignOut, side, small = true)
        }
    }
    HorizontalDivider()
    SettingRow("Passkey for signing in", passkey)
    if (passkeyButton != null && onPasskey != null) {
        val main = passkeyButton == "Add a passkey"
        Press(
            label = passkeyButton,
            onClick = onPasskey,
            modifier = if (main) Modifier.fillMaxWidth() else Modifier,
            kind = if (main) PressKind.MAIN else PressKind.PLAIN,
            small = !main,
        )
    }
}

/** Internet, Downloaded and Uploaded. */
@Composable
fun ParityFacts(phone: PhoneVpn, exit: String?, lost: Boolean) = Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(10.dp)) {
    val since = if (phone.on) "Since connected" else if (phone.rxBytes + phone.txBytes > 0L) "Last VPN session" else "Not connected"
    Facts(
        "Internet" to ParityLogic.internet(phone, exit, lost),
        "Downloaded" to Fact(PhoneLogic.formatBytes(phone.rxBytes), since),
        "Uploaded" to Fact(PhoneLogic.formatBytes(phone.txBytes), since),
    )
    HorizontalDivider()
}

/** The exit nodes, one tap each. The same lines are in the widget's window. */
@Composable
internal fun ExitRows(rows: List<ExitRow>, enabled: Boolean, onSelect: (ExitOption) -> Unit) =
    Column(Modifier.fillMaxWidth().selectableGroup()) {
        rows.forEach { row ->
            HorizontalDivider()
            val on = row.option.current
            Row(
                Modifier
                    .fillMaxWidth()
                    .background(if (on) MaterialTheme.colorScheme.surfaceVariant else Color.Transparent)
                    .selectable(selected = on, enabled = enabled, role = Role.RadioButton) { onSelect(row.option) }
                    .alpha(if (enabled) 1f else 0.7f)
                    .heightIn(min = 48.dp)
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                Arrangement.spacedBy(10.dp),
                Alignment.CenterVertically,
            ) {
                RadioMark(on)
                Column(Modifier.weight(1f)) {
                    Text(row.name, style = Words.name)
                    if (row.address.isNotEmpty()) Quiet(row.address)
                    if (largeText()) ExitState(row, TextAlign.Start)
                }
                if (!largeText()) Box(Modifier.weight(1f), Alignment.CenterEnd) { ExitState(row, TextAlign.End) }
            }
        }
    }

@Composable
private fun ExitState(row: ExitRow, align: TextAlign) = Row(
    horizontalArrangement = Arrangement.spacedBy(7.dp),
    verticalAlignment = Alignment.CenterVertically,
) {
    if (row.tone != null) StatusDot(row.tone)
    val bad = row.tone == Tone.BAD
    Text(
        row.state,
        color = if (bad) toneColour(Tone.BAD) else MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = align,
        style = Words.small,
    )
}

/** Open alerts and the last ten. [onOpen] gets a place in the screens. */
@Composable
fun ParityAlerts(state: WatchState, nowMs: Long, onOpen: (String) -> Unit) {
    val status = state.status
    if (status != null) {
        Group("Open alerts", sub = "Opens in OpsDesk") {
            when {
                "alerts" in status.missing -> Quiet("The open alerts could not be read.")
                status.alerts.isEmpty() -> Quiet("No open alerts")
                else -> Column {
                    status.alerts.forEach { a ->
                        val since = if (a.sinceMs > 0L) PhoneLogic.formatAgo(a.sinceMs, nowMs) else ""
                        OpenRow(a.title, since, a.subject, { onOpen(a.place) }, tone = if (a.critical) Tone.BAD else Tone.WARN)
                    }
                }
            }
        }
    }
    if (state.recent.isNotEmpty()) {
        Group("Recent alerts", sub = "Last ${ParityLogic.MAX_RECENT}") {
            Column {
                state.recent.forEach { r ->
                    val times = if (r.count > 1) "${r.count} times" else ""
                    OpenRow(r.title, ParityLogic.clock(r.atMs, ZoneId.systemDefault()), times, { onOpen(r.place) })
                }
            }
        }
    }
}

/** [me] is this phone's own device on the server. */
@Composable
fun ParityDevices(state: WatchState, me: String?, onOpen: (String) -> Unit) {
    val status = state.status ?: return
    val online = status.devices.count { it.online }
    Group("Devices", sub = if (status.devices.isEmpty()) "" else "$online of ${status.devices.size} online") {
        if ("devices" in status.missing || status.devices.isEmpty()) {
            Quiet("No devices have been read yet.")
        } else {
            Column {
                status.devices.forEachIndexed { i, d ->
                    if (i > 0) HorizontalDivider()
                    OpenRow(
                        if (d.id == me) "${d.name} · This phone" else d.name,
                        "",
                        d.state,
                        { onOpen(d.place) },
                        tone = d.tone,
                        warning = d.alert,
                        warningTone = if (d.alertCritical) Tone.BAD else Tone.WARN,
                    )
                }
            }
        }
    }
}

/** Alert notifications. [onAllowNotes] is null when Android shows this app's notifications. */
@Composable
fun ParityOptions(state: WatchState, nowMs: Long, watch: ServerWatch, onAllowNotes: (() -> Unit)?) = Group("Notifications", quiet = true) {
    val muted = ParityLogic.muted(state.mutedUntilMs, nowMs)
    SettingRow(
        "Alert notifications",
        when {
            onAllowNotes != null -> "Android does not show notifications of this app, so OpsDesk alerts stay silent."
            muted -> "Muted. Muted until ${ParityLogic.clock(state.mutedUntilMs, ZoneId.systemDefault())}."
            else -> "Show OpsDesk alerts on this phone, while the app is open."
        },
    )
    when {
        onAllowNotes != null -> Press("Allow notifications", onAllowNotes, small = true)
        muted -> Press("Unmute", watch::unmute, small = true)
        else -> Presses { side ->
            Press("Mute for 1 hour", { watch.mute(tomorrow = false) }, side, small = true)
            Press("Until tomorrow (8:00)", { watch.mute(tomorrow = true) }, side, small = true)
        }
    }
}

/** [pin] is the accepted certificate; null when Android itself trusts the server's. */
@Composable
fun ParityServer(address: String?, pin: String?, state: WatchState, me: String?, onOpen: (String) -> Unit) {
    if (address == null) return
    Group("OpsDesk server", quiet = true) {
        val status = state.status
        val (tone, label) = ParityLogic.server(status, state.reachable)
        KeyValue("Server", if (status == null || status.name.isEmpty()) "Unknown" else "${status.name} ${status.version}".trim())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            StatusDot(tone)
            Text(label, style = Words.text)
        }
        if (pin == null) {
            KeyValue("Certificate", "Checked by Android")
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text("Certificate", style = Words.name)
                Fingerprint(pin, Words.small)
            }
        }
        status?.devices?.firstOrNull { it.id == me }?.let { d -> Press("Open this phone in OpsDesk", { onOpen(d.place) }, kind = PressKind.LINK) }
    }
}

@Composable
internal fun Fingerprint(sha256: String, style: TextStyle) = Text(
    ParityLogic.fingerprint(sha256),
    color = MaterialTheme.colorScheme.onSurfaceVariant,
    style = style.copy(fontFamily = FontFamily.Monospace),
)

@Composable
fun ParityRemove(onForget: () -> Unit, onUninstall: () -> Unit) = Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
    Presses { side ->
        Press("Forget OpsDesk…", onForget, side, kind = PressKind.DANGER, small = true)
        Press("Uninstall…", onUninstall, side, kind = PressKind.DANGER, small = true)
    }
    Quiet("Forget OpsDesk deletes the saved sign-in and server on this phone. Uninstall opens Android's page of this app.")
}

@Composable
fun ParityForgetDialog(onYes: () -> Unit, onClose: () -> Unit) = Ask(
    title = "Forget OpsDesk?",
    text = "The sign-in, the server's address, its accepted certificate and this phone's passkey are deleted on this phone. " +
        "The VPN stays as it is. If this phone has a passkey, first remove it in OpsDesk too: Settings, Signing in.",
    yes = "Forget",
    onYes = {
        onClose()
        onYes()
    },
    onClose = onClose,
    danger = true,
)
