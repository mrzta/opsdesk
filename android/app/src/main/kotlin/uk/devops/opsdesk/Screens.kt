package uk.devops.opsdesk

import android.view.accessibility.AccessibilityManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

/** The bar at the bottom of the screens and the widest page that has it: frontend/desktop/phone-frame.css. */
private val BAR = 64.dp
private val BAR_WIDEST = 600.dp

/**
 * The VPN page, where the app opens, and the settings of this phone lie over whatever is open, so that stays as it was. While [locked] only the page itself is kept,
 * out of sight, so that nothing open in it is lost.
 */
@Composable
fun App(ui: Ui, desk: Desk, host: PhoneHost, model: MainViewModel, locked: Boolean, leave: () -> Unit) = Box(Modifier.fillMaxSize()) {
    when (ui.step) {
        Step.SERVER -> if (!locked) ServerForm(ui, model)
        Step.TRUST -> if (!locked) TrustForm(ui, model)
        Step.DESK -> DeskScreen(ui, desk, model, locked)
    }
    if (ui.section.isNotEmpty() && !locked) {
        val first = ui.section == "vpn"
        BackHandler { if (first) leave() else model.backFromPhone() }
        val works = remember { desk.works() }
        val reader = screenReader()
        // Then the screens show their bar, and it can be pressed. A screen reader is kept out of the covered page.
        val bar = ui.step == Step.DESK && ui.link == Link.OK && ui.failed == null && works && !reader
        // Its place stays free while the screens are still loading, so that nothing on the first page jumps.
        val soon = ui.step == Step.DESK && ui.link == Link.LOOKING && ui.failed == null && works && !reader
        Box(Modifier.fillMaxSize().then(if (bar) Modifier else Modifier.background(MaterialTheme.colorScheme.background))) {
            BoxWithConstraints(Modifier.fillMaxSize().safeDrawingPadding()) {
                val below = (bar || soon) && maxWidth <= BAR_WIDEST
                Surface(Modifier.fillMaxSize().padding(bottom = if (below) BAR else 0.dp)) {
                    Column {
                        if (!first) BackRow("Back", model::backFromPhone) else if (!below) BackRow("Open OpsDesk", model::closePhone)
                        PhonePage(host, ui.section, { model.openPhone(it) }, Modifier.weight(1f).fillMaxWidth())
                    }
                }
            }
        }
    }
}

/** Whether TalkBack or another reader that explores by touch is on. */
@Composable
private fun screenReader(): Boolean {
    val context = LocalContext.current
    val manager = remember(context) { context.getSystemService(AccessibilityManager::class.java) }
    var on by remember(manager) { mutableStateOf(manager?.isTouchExplorationEnabled == true) }
    DisposableEffect(manager) {
        val listener = AccessibilityManager.TouchExplorationStateChangeListener { on = it }
        manager?.addTouchExplorationStateChangeListener(listener)
        onDispose { manager?.removeTouchExplorationStateChangeListener(listener) }
    }
    return on
}

@Composable
internal fun BackRow(label: String, onClick: () -> Unit) = Column {
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick).heightIn(min = 48.dp).padding(horizontal = 12.dp),
        Arrangement.spacedBy(6.dp),
        Alignment.CenterVertically,
    ) {
        Icon(Signs.back, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.secondary)
        Text(label, color = MaterialTheme.colorScheme.secondary, style = Words.text.copy(fontWeight = FontWeight.SemiBold))
    }
    HorizontalDivider()
}

// ---------------------------------------------------------------- the screens

@Composable
private fun DeskScreen(ui: Ui, desk: Desk, model: MainViewModel, locked: Boolean) {
    val server = ui.server ?: return
    val covered = ui.section.isNotEmpty()
    BackHandler(enabled = ui.failed == null && !locked) { desk.back() }
    // The bars and the keyboard get the page's own colour around them.
    Column(Modifier.fillMaxSize().background(Color(DeskBridge.colour(ui.scheme))).safeDrawingPadding()) {
        val works = remember { desk.works() }
        when {
            locked && (!works || ui.failed != null) -> Unit
            !works -> Stop(
                "This phone's web view is too old or switched off, so it can't show OpsDesk. " +
                    "Update \"Android System WebView\" and Chrome in the Play Store, then open this app again.",
                Modifier.weight(1f),
                retry = null,
                model,
            )
            ui.failed != null -> Stop(ui.failed, Modifier.weight(1f), model::tryAgain, model)
            else -> {
                key(ui.page) {
                    AndroidView(
                        factory = { desk.open(server, model.startAddress()) },
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                        onRelease = desk::close,
                    )
                }
                LaunchedEffect(covered, locked, ui.page) { desk.cover(covered, locked) }
                // A notification's place waits until the app is unlocked.
                LaunchedEffect(ui.place, ui.page, locked) {
                    ui.place?.takeIf { !locked }?.let {
                        desk.go(it)
                        model.opened()
                    }
                }
                if (!locked) {
                    when (ui.link) {
                        Link.AWAY -> Strip(ui.why, model::tryAgain, model)
                        Link.SIGNED_OUT -> Strip("You are not signed in. This phone's VPN works without it.", null, model)
                        Link.LOOKING, Link.OK -> Unit
                    }
                }
            }
        }
    }
}

/** Under the page: why there is nothing from the server, and the way to the VPN. */
@Composable
private fun Strip(why: String, retry: (() -> Unit)?, model: MainViewModel) = Surface(color = MaterialTheme.colorScheme.surfaceVariant) {
    Column(Modifier.fillMaxWidth()) {
        HorizontalDivider()
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            Text(why, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = Words.small)
            Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                Press("This phone's VPN", { model.openPhone() }, kind = PressKind.LINK)
                if (retry != null) Press("Try again", retry, kind = PressKind.LINK)
            }
        }
    }
}

/** Instead of the page, when it can't be shown at all. */
@Composable
private fun Stop(why: String, modifier: Modifier, retry: (() -> Unit)?, model: MainViewModel) = Surface(modifier.fillMaxWidth()) {
    Column(
        Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 24.dp),
        Arrangement.spacedBy(12.dp),
    ) {
        Text("OpsDesk can't be shown", Modifier.semantics { heading() }, style = Words.page)
        Text(why, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = Words.text)
        if (retry != null) Press("Try again", retry, Modifier.fillMaxWidth(), PressKind.MAIN)
        Press("This phone's VPN", { model.openPhone() }, Modifier.fillMaxWidth())
        Press("Use another server", model::otherServer, kind = PressKind.LINK)
    }
}

// ---------------------------------------------------------------- choosing the server

@Composable
private fun ServerForm(ui: Ui, model: MainViewModel) = Form("Your OpsDesk server", ui) {
    var address by rememberSaveable(ui.address) { mutableStateOf(ui.address) }
    BackHandler(enabled = ui.server != null) { model.backToServer() }
    Text("The address you open OpsDesk at in a browser.", style = Words.text)
    Field(
        "Address",
        address,
        { address = it },
        KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Uri,
            imeAction = ImeAction.Go,
        ),
        enabled = !ui.busy,
        onDone = { model.connect(address) },
    )
    Go("Continue", ui, address.isNotBlank()) { model.connect(address) }
    if (ui.server != null) Press("Cancel", model::backToServer, Modifier.fillMaxWidth(), enabled = !ui.busy)
    // Away from home the VPN comes first, so it can be reached before there is a server.
    PhoneRow(model)
}

@Composable
private fun TrustForm(ui: Ui, model: MainViewModel) {
    val changed = ui.certificate?.changed == true
    Form(if (changed) "The certificate has changed" else "Is this your server?", ui) {
        BackHandler { if (!ui.busy) model.otherServer() }
        if (changed) {
            Notice(
                Tone.BAD,
                "Certificate changed",
                "${ui.address} shows another certificate than the one you accepted. That is normal after it was " +
                    "renewed or the server was set up again. If neither happened, someone may be in between: do not continue.",
            )
        } else {
            Text(
                "Android can't check who ${ui.address} is. That is normal for a new OpsDesk server, which makes its own certificate.",
                style = Words.text,
            )
        }
        Text("Compare this SHA-256 fingerprint with the one your browser shows for the server's certificate:", style = Words.text)
        Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.small, color = MaterialTheme.colorScheme.surfaceVariant) {
            Box(Modifier.padding(12.dp)) { Fingerprint(ui.certificate?.sha256.orEmpty(), Words.text) }
        }
        Go("It matches, continue", ui, true, model::trust)
        Press("Cancel", model::otherServer, Modifier.fillMaxWidth(), enabled = !ui.busy)
        PhoneRow(model)
    }
}

/** The way to the VPN, which needs no server page. */
@Composable
private fun PhoneRow(model: MainViewModel) = Column {
    HorizontalDivider()
    OpenRow("This phone's VPN", "", "Works without signing in", { model.openPhone() })
}

@Composable
private fun Form(title: String, ui: Ui, content: @Composable ColumnScope.() -> Unit) = Surface(Modifier.fillMaxSize()) {
    Box(Modifier.fillMaxSize().safeDrawingPadding(), Alignment.TopCenter) {
        Column(
            Modifier.widthIn(max = 460.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 24.dp),
            Arrangement.spacedBy(12.dp),
        ) {
            Text(title, Modifier.semantics { heading() }, style = Words.page)
            ui.error?.let { Notice(Tone.BAD, "Not done", it) }
            content()
        }
    }
}

@Composable
private fun Go(label: String, ui: Ui, enabled: Boolean, onClick: () -> Unit) =
    Press(if (ui.busy) "One moment…" else label, onClick, Modifier.fillMaxWidth(), PressKind.MAIN, enabled = enabled, busy = ui.busy)
