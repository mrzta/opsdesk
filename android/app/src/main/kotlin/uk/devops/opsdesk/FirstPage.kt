package uk.devops.opsdesk

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Text
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** The name of the app, with the way to the settings of this phone beside it. */
@Composable
internal fun FirstTop(onSettings: () -> Unit) = Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
    Logo(30.dp)
    Text("OpsDesk VPN", Modifier.weight(1f).semantics { heading() }, style = Words.window.copy(fontWeight = FontWeight.SemiBold))
    SignButton(Signs.settings, "Settings of this phone", onSettings)
}

@Composable
internal fun SignButton(sign: ImageVector, label: String, onClick: () -> Unit) = Box(
    Modifier.size(48.dp).clip(CircleShape).clickable(role = Role.Button, onClickLabel = label, onClick = onClick)
        .semantics { contentDescription = label },
    Alignment.Center,
) { Icon(sign, null, Modifier.size(22.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant) }

/** The round button with its ring, and the state in words below it. */
@Composable
internal fun FirstButton(words: FirstWords, on: Boolean, turning: Boolean, onTap: () -> Unit) = Column(
    Modifier.fillMaxWidth(),
    horizontalAlignment = Alignment.CenterHorizontally,
) {
    val colours = MaterialTheme.colorScheme
    Box(Modifier.padding(vertical = 16.dp).size(196.dp), Alignment.Center) {
        if (turning) {
            CircularProgressIndicator(Modifier.fillMaxSize(), color = colours.primary, strokeWidth = 5.dp, trackColor = Color.Transparent)
        } else {
            Box(Modifier.fillMaxSize().border(4.dp, toneColour(words.tone), CircleShape))
        }
        Box(
            Modifier
                .size(162.dp)
                .clip(CircleShape)
                .background(if (on) colours.primary else colours.surfaceContainer)
                .then(if (on) Modifier else Modifier.border(1.dp, colours.outlineVariant, CircleShape))
                .clickable(enabled = words.tap.isNotEmpty(), role = Role.Button, onClick = onTap)
                .semantics { contentDescription = words.tap.removePrefix("Tap to ").replaceFirstChar { it.uppercase() }.ifEmpty { words.title } },
            Alignment.Center,
        ) {
            Icon(Signs.power, null, Modifier.size(56.dp), tint = if (on) colours.onPrimary else colours.onSurface)
        }
    }
    Text(
        words.title,
        Modifier.semantics {
            heading()
            liveRegion = LiveRegionMode.Polite
        },
        textAlign = TextAlign.Center,
        style = Words.status.copy(fontSize = if (words.title.length > 18) 24.sp else 28.sp),
    )
    Text(words.line, Modifier.padding(top = 6.dp), color = colours.onSurfaceVariant, textAlign = TextAlign.Center, style = Words.text)
    // The button itself says this to a screen reader.
    Text(
        words.tap,
        Modifier.padding(top = 6.dp).clearAndSetSemantics {},
        color = colours.onSurfaceVariant,
        textAlign = TextAlign.Center,
        style = Words.small,
    )
}

/** A grey name on the left and what it is on the right. With [onClick] it opens something. */
@Composable
internal fun FirstRow(label: String, value: String, bad: Boolean = false, onClick: (() -> Unit)? = null) = Column {
    val ink = if (bad) toneColour(Tone.BAD) else MaterialTheme.colorScheme.onSurface
    val row = Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier)
        .semantics(mergeDescendants = true) {}.heightIn(min = 52.dp).padding(horizontal = 16.dp, vertical = 8.dp)
    Row(row, Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
        if (largeText()) {
            Column(Modifier.weight(1f)) {
                Quiet(label)
                Text(value, color = ink, style = Words.name)
            }
        } else {
            Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, style = Words.text)
            Text(value, Modifier.weight(1f), color = ink, textAlign = TextAlign.End, style = Words.name)
        }
        if (onClick != null) Icon(Signs.next, null, Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** The exit nodes, from the bottom of the screen. [why] is the result, or why nothing can be chosen. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun FirstExits(
    rows: List<ExitRow>,
    traffic: TrafficMode,
    why: String,
    bad: Boolean,
    foot: String,
    enabled: Boolean,
    onSelect: (ExitOption) -> Unit,
    onClose: () -> Unit,
    more: @Composable () -> Unit,
) = ModalBottomSheet(
    onDismissRequest = onClose,
    sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    containerColor = MaterialTheme.colorScheme.surfaceContainer,
    contentColor = MaterialTheme.colorScheme.onSurface,
    dragHandle = null,
) {
    Column(Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 16.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("Go out through", Modifier.weight(1f).semantics { heading() }, style = Words.window)
            SignButton(Signs.close, "Close", onClose)
        }
        Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
            Column(Modifier.selectableGroup()) { rows.forEach { ExitLine(it, traffic, enabled, onSelect) } }
            if (why.isNotEmpty()) {
                Text(
                    why,
                    Modifier.padding(top = 12.dp).semantics { liveRegion = LiveRegionMode.Polite },
                    color = if (bad) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                    style = Words.small,
                )
            }
            if (foot.isNotEmpty()) Quiet(foot, Modifier.padding(top = 12.dp))
            Box(Modifier.padding(top = 8.dp)) { more() }
        }
    }
}

/** The other devices, from the bottom of the screen. A tap copies what other apps on this phone can use: the name, or with [direct] the address. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun FirstDevices(others: List<OtherDevice>, direct: Boolean, copied: String, onCopy: (String) -> Unit, onClose: () -> Unit) = ModalBottomSheet(
    onDismissRequest = onClose,
    sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    containerColor = MaterialTheme.colorScheme.surfaceContainer,
    contentColor = MaterialTheme.colorScheme.onSurface,
    dragHandle = null,
) {
    Column(Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 16.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text("Your devices", Modifier.weight(1f).semantics { heading() }, style = Words.window)
            SignButton(Signs.close, "Close", onClose)
        }
        Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
            others.forEach {
                val text = FirstLogic.toUse(it, direct)
                Column(
                    Modifier.fillMaxWidth().clip(MaterialTheme.shapes.medium).clickable(onClickLabel = "Copy $text", role = Role.Button) { onCopy(text) }
                        .heightIn(min = 60.dp).padding(horizontal = 12.dp, vertical = 8.dp),
                    Arrangement.Center,
                ) {
                    Text(text, style = Words.card)
                    Quiet(if (copied == text) "Copied" else listOf(it.device, if (direct) it.name else it.address).filter { x -> x.isNotEmpty() && x != text }.joinToString(" · "))
                }
            }
            Quiet(FirstLogic.howToUse(others, direct), Modifier.padding(top = 12.dp))
        }
    }
}

@Composable
private fun ExitLine(row: ExitRow, traffic: TrafficMode, enabled: Boolean, onSelect: (ExitOption) -> Unit) = Column(Modifier.padding(vertical = 2.dp)) {
    val on = row.option.current
    Row(
        Modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.medium)
            .background(if (on) MaterialTheme.colorScheme.surfaceVariant else Color.Transparent)
            .selectable(selected = on, enabled = enabled, role = Role.RadioButton) { onSelect(row.option) }
            .alpha(if (enabled) 1f else 0.7f)
            .heightIn(min = 64.dp)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        Arrangement.spacedBy(12.dp),
        Alignment.CenterVertically,
    ) {
        StatusDot(row.tone ?: Tone.OK)
        Column(Modifier.weight(1f)) {
            Text(if (row.option.node.isEmpty()) FirstLogic.none(traffic) else row.name, style = Words.card)
            Quiet(listOf(FirstLogic.exitState(row, traffic), row.address).filter { it.isNotEmpty() }.joinToString(" · "))
        }
        if (on) Icon(Signs.check, null, Modifier.size(22.dp), tint = MaterialTheme.colorScheme.primary)
    }
}

/** Android Auto and the VPN, on the page with the settings of this phone. */
@Composable
internal fun CarGroup(on: Boolean, installed: Boolean, busy: Boolean, onChange: (Boolean) -> Unit) = Group("Android Auto") {
    SwitchRow(
        "Android Auto works outside the VPN",
        if (installed) {
            "Android Auto can't reach the car through a VPN. All other apps stay in it. If Android blocks connections without VPN, that can still stop it."
        } else {
            "Android Auto is not on this phone. This counts once it is."
        },
        on,
    ) { if (!busy) onChange(it) }
}
