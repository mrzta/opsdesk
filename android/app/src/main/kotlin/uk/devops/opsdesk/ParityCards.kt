package uk.devops.opsdesk

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.compositeOver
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
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

// ---------------------------------------------------------------- the parts, as in the Windows app (desktop/window)

/** Large letters: what stands side by side goes below each other. */
@Composable
internal fun largeText(): Boolean = LocalDensity.current.fontScale > 1.3f

/** The icons of the Windows app's own pages. */
internal object Signs {
    private const val SHIELD = "M12 3l7 3v5c0 4.4-2.9 8.4-7 10-4.1-1.6-7-5.6-7-10V6l7-3z"

    val shield = sign(SHIELD)
    val next = sign("M9 5.3l6.7 6.7L9 18.7")
    val back = sign("M15 5.3L8.3 12l6.7 6.7")
    val power = sign("M12 3v9", "M18.4 6.6a9 9 0 1 1-12.8 0")
    val settings = sign("M4 7h9", "M17 7h3", "M15 5v4", "M4 17h3", "M11 17h9", "M9 15v4")
    val close = sign("M6 6l12 12", "M18 6L6 18")
    val check = sign("M5 12.5l4.5 4.5L19 7.5")
    val say = sign("M12 11v6", "M12 7v0.1")
    val warn = sign("M12 6.5v7", "M12 17.4v0.1")

    /** The corners of a frame, with a code in it. */
    val scan = sign("M4 8V5.5A1.5 1.5 0 0 1 5.5 4H8", "M16 4h2.5A1.5 1.5 0 0 1 20 5.5V8", "M20 16v2.5a1.5 1.5 0 0 1-1.5 1.5H16", "M8 20H5.5A1.5 1.5 0 0 1 4 18.5V16", "M8.5 8.5h2v2h-2z", "M13.5 8.5h2v2h-2z", "M8.5 13.5h2v2h-2z", "M13.5 13.5h2v2h-2z")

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
        border = if (kind == PressKind.PLAIN || kind == PressKind.DANGER) BorderStroke(1.dp, colours.outlineVariant) else null,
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

/** A card, as in the other OpsDesk apps. */
@Composable
internal fun Panel(modifier: Modifier = Modifier, inside: Dp = 16.dp, content: @Composable ColumnScope.() -> Unit) = Column(
    modifier
        .fillMaxWidth()
        .clip(MaterialTheme.shapes.large)
        .background(MaterialTheme.colorScheme.surfaceContainer)
        .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.large)
        .padding(inside),
    Arrangement.spacedBy(12.dp),
    content = content,
)

/** A part of the page: its name, and a card below it. */
@Composable
internal fun Group(title: String, content: @Composable ColumnScope.() -> Unit) = Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(8.dp)) {
    Text(title, Modifier.padding(start = 4.dp, top = 4.dp).semantics { heading() }, style = Words.card)
    Panel(content = content)
}

/** A message above the page; [tone] null is only news. */
@Composable
internal fun Notice(tone: Tone?, title: String, text: String, button: String = "", onClick: () -> Unit = {}) {
    val ink = if (tone == null) MaterialTheme.colorScheme.onSurface else toneColour(tone)
    Surface(
        Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = if (tone == null) MaterialTheme.colorScheme.surfaceContainer else ink.copy(alpha = 0.1f).compositeOver(MaterialTheme.colorScheme.surfaceContainer),
        contentColor = MaterialTheme.colorScheme.onSurface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Row(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), Arrangement.spacedBy(12.dp)) {
            val sign = when (tone) {
                Tone.OK -> Signs.check
                Tone.BAD -> Signs.close
                Tone.WARN -> Signs.warn
                else -> Signs.say
            }
            Box(Modifier.size(20.dp).background(if (tone == null) MaterialTheme.colorScheme.primary else ink, CircleShape), Alignment.Center) {
                Icon(sign, null, Modifier.size(14.dp), tint = MaterialTheme.colorScheme.surfaceContainer)
            }
            Column(Modifier.weight(1f), Arrangement.spacedBy(8.dp)) {
                Text(
                    buildAnnotatedString {
                        withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(title) }
                        append("  ")
                        append(text)
                    },
                    Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    style = Words.small,
                )
                if (button.isNotEmpty()) Press(button, onClick, small = true)
            }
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
        Text(label, style = Words.name)
        if (state.isNotEmpty()) Quiet(state)
    } else {
        Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp)) {
            Text(label, Modifier.weight(1f), style = Words.name)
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
    hidden: Boolean = false,
    onDone: (() -> Unit)? = null,
) = Column(modifier.fillMaxWidth(), Arrangement.spacedBy(4.dp)) {
    val colours = MaterialTheme.colorScheme
    var here by remember { mutableStateOf(false) }
    // The field itself says its name to a screen reader.
    Text(label, Modifier.clearAndSetSemantics {}, color = colours.onSurfaceVariant, style = Words.small.copy(fontWeight = FontWeight.SemiBold))
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        modifier = Modifier.fillMaxWidth().semantics { contentDescription = label }.onFocusChanged { here = it.isFocused }.clip(MaterialTheme.shapes.small).drawWithContent {
            drawContent()
            val thick = (if (here) 2.dp else 1.dp).toPx()
            drawRect(if (here) colours.secondary else colours.outline, Offset(0f, size.height - thick), Size(size.width, thick))
        },
        enabled = enabled,
        textStyle = Words.input,
        singleLine = true,
        keyboardOptions = options,
        keyboardActions = if (onDone == null) KeyboardActions.Default else KeyboardActions(onAny = { onDone() }),
        visualTransformation = if (hidden) PasswordVisualTransformation() else VisualTransformation.None,
        shape = MaterialTheme.shapes.small,
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = colours.surfaceDim,
            unfocusedContainerColor = colours.surfaceDim,
            disabledContainerColor = colours.surfaceDim,
            focusedBorderColor = colours.outlineVariant,
            unfocusedBorderColor = colours.outlineVariant,
            disabledBorderColor = colours.outlineVariant,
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
            .size(44.dp, 24.dp)
            .background(if (on) colours.secondary else Color.Transparent, CircleShape)
            .border(1.dp, if (on) colours.secondary else colours.outline, CircleShape)
            .padding(5.dp),
        if (on) Alignment.CenterEnd else Alignment.CenterStart,
    ) {
        Box(Modifier.size(14.dp).background(if (on) colours.onPrimary else colours.onSurfaceVariant, CircleShape))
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
        Text(label, style = Words.name)
        Quiet(note)
    }
    SwitchMark(on)
}

// ---------------------------------------------------------------- the page

/** Internet, Downloaded and Uploaded. */
@Composable
fun ParityFacts(phone: PhoneVpn, exit: String?, lost: Boolean) = Panel {
    val since = if (phone.on) "Since connected" else if (phone.rxBytes + phone.txBytes > 0L) "Last VPN session" else "Not connected"
    Facts(
        "Internet" to ParityLogic.internet(phone, exit, lost),
        "Downloaded" to Fact(PhoneLogic.formatBytes(phone.rxBytes), since),
        "Uploaded" to Fact(PhoneLogic.formatBytes(phone.txBytes), since),
    )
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
