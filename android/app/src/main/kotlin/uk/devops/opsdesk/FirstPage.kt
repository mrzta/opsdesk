package uk.devops.opsdesk

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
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
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.graphics.Brush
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
internal fun FirstTop(onSettings: () -> Unit) = Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
    Text("OpsDesk VPN", Modifier.weight(1f).semantics { heading() }, style = Words.window.copy(fontWeight = FontWeight.SemiBold))
    SignButton(Signs.settings, "Settings of this phone", onSettings)
}

@Composable
private fun SignButton(sign: ImageVector, label: String, onClick: () -> Unit) = Box(
    Modifier.size(48.dp).clip(CircleShape).clickable(role = Role.Button, onClickLabel = label, onClick = onClick)
        .semantics { contentDescription = label },
    Alignment.Center,
) { Icon(sign, null, Modifier.size(22.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant) }

/** The round button with its ring, and the state in words below it. */
@Composable
internal fun FirstButton(words: FirstWords, on: Boolean, onTap: () -> Unit) = Column(
    Modifier.fillMaxWidth(),
    horizontalAlignment = Alignment.CenterHorizontally,
) {
    val colours = MaterialTheme.colorScheme
    val good = words.tone == Tone.OK
    val ring = if (words.tone == Tone.IDLE) colours.outlineVariant else toneColour(words.tone)
    val glow = if (good) Brush.radialGradient(0.70f to ring.copy(alpha = 0.28f), 1f to Color.Transparent) else null
    Box(Modifier.size(244.dp).then(if (glow != null) Modifier.background(glow, CircleShape) else Modifier), Alignment.Center) {
        Box(Modifier.size(204.dp).background(colours.background, CircleShape).border(2.dp, ring, CircleShape), Alignment.Center) {
            Box(
                Modifier
                    .size(168.dp)
                    .clip(CircleShape)
                    .background(if (on) colours.primary else colours.surfaceVariant)
                    .clickable(enabled = words.tap.isNotEmpty(), role = Role.Button, onClick = onTap)
                    .semantics { contentDescription = words.tap.removePrefix("Tap to ").replaceFirstChar { it.uppercase() }.ifEmpty { words.title } },
                Alignment.Center,
            ) {
                Icon(Signs.power, null, Modifier.size(64.dp), tint = if (on) colours.onPrimary else colours.onSurfaceVariant)
            }
        }
    }
    Text(
        words.title,
        Modifier.semantics {
            heading()
            liveRegion = LiveRegionMode.Polite
        },
        color = if (good || words.tone == Tone.BAD) ring else colours.onSurface,
        textAlign = TextAlign.Center,
        style = Words.status.copy(fontSize = if (words.title.length > 18) 24.sp else 32.sp),
    )
    Text(words.line, Modifier.padding(top = 6.dp), textAlign = TextAlign.Center, style = Words.text.copy(fontSize = 15.sp))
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
    HorizontalDivider()
    val ink = if (bad) toneColour(Tone.BAD) else MaterialTheme.colorScheme.onSurface
    val row = Modifier.fillMaxWidth().then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier)
        .semantics(mergeDescendants = true) {}.heightIn(min = 52.dp).padding(vertical = 8.dp)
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

@Composable
internal fun FirstAttention(count: Int, onClick: () -> Unit) = Column {
    HorizontalDivider()
    val ink = toneColour(Tone.WARN)
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick).heightIn(min = 52.dp),
        Arrangement.spacedBy(10.dp),
        Alignment.CenterVertically,
    ) {
        Icon(Signs.warning, null, Modifier.size(20.dp), tint = ink)
        Text(FirstLogic.attention(count), Modifier.weight(1f), color = ink, style = Words.name)
        Icon(Signs.next, null, Modifier.size(16.dp), tint = ink)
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
            HorizontalDivider()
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

@Composable
private fun ExitLine(row: ExitRow, traffic: TrafficMode, enabled: Boolean, onSelect: (ExitOption) -> Unit) = Column {
    HorizontalDivider()
    val on = row.option.current
    Row(
        Modifier
            .fillMaxWidth()
            .selectable(selected = on, enabled = enabled, role = Role.RadioButton) { onSelect(row.option) }
            .alpha(if (enabled) 1f else 0.7f)
            .heightIn(min = 64.dp)
            .padding(vertical = 8.dp),
        Arrangement.spacedBy(12.dp),
        Alignment.CenterVertically,
    ) {
        StatusDot(row.tone ?: Tone.OK)
        Column(Modifier.weight(1f)) {
            Text(if (row.option.node.isEmpty()) FirstLogic.none(traffic) else row.name, style = Words.card)
            Quiet(listOf(FirstLogic.exitState(row, traffic), row.address).filter { it.isNotEmpty() }.joinToString(" · "))
        }
        if (on) Icon(Signs.check, null, Modifier.size(22.dp), tint = toneColour(Tone.OK))
    }
}

/** Android Auto and the VPN, on the page with the settings of this phone. */
@Composable
internal fun CarGroup(on: Boolean, installed: Boolean, busy: Boolean, onChange: (Boolean) -> Unit) = Group("Android Auto", quiet = true) {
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
