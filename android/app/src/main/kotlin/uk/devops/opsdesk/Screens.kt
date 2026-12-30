package uk.devops.opsdesk

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

/** Three pages: the one that connects this phone, the VPN, and the settings of this phone. */
@Composable
fun App(ui: Ui, phone: PhoneVpn, host: PhoneHost, model: MainViewModel, leave: () -> Unit) = Mica {
    Column(Modifier.safeDrawingPadding()) {
        val fill = Modifier.weight(1f).fillMaxWidth()
        if (ui.settings) {
            BackHandler { model.settings(false) }
            BackRow("Back") { model.settings(false) }
            PhonePage(host, settings = true, connect = false, fill)
        } else if (phone.client == null || ui.login.open) {
            BackHandler { if (ui.login.busy) Unit else if (ui.login.who || ui.login.typing || phone.client != null) model.back() else leave() }
            LoginPage(ui.login, phone.client, host, model, fill)
        } else {
            BackHandler { leave() }
            PhonePage(host, settings = false, ui.connect, fill)
        }
    }
    if (ui.replace) {
        Ask(
            title = "Replace the VPN on this phone?",
            text = "This phone has a VPN already, and the app connects to one server at a time. Once this server answers, the old connection is deleted " +
                "here. If it does not answer, you keep the old one.",
            yes = "Replace",
            onYes = { model.replace(true) },
            onClose = { model.replace(false) },
        )
    }
    ui.invited?.let { asked ->
        val host = asked.link.origin.substringAfter("://")
        if (asked.own != null) {
            Ask(
                title = "Is this your server?",
                text = "$host made its own certificate, as new OpsDesk servers do, so nobody else vouches for it. Continue only if the invitation came " +
                    "from somebody you trust, and not on a strange Wi-Fi.\n\nSHA-256: ${asked.own}",
                yes = "Continue",
                onYes = { model.answer(true) },
                onClose = { model.answer(false) },
            )
        } else {
            Ask(
                title = "Join this VPN?",
                text = "The invitation is for ${asked.whom}, on $host. It works once, and this phone uses it now. The internet of this phone then goes " +
                    "through that VPN. Do you not know who sent it? Press Cancel.",
                yes = "Join",
                onYes = { model.answer(true) },
                onClose = { model.answer(false) },
            )
        }
    }
    ui.got?.let { got -> PasswordOnce(ui.login.server, got, model::noted) }
}

/** The password of an invitation, which the server shows only once. Only the button closes it: a tap beside it would lose the password. */
@Composable
private fun PasswordOnce(server: String, got: Invitation.Opened, onNoted: () -> Unit) = OwnWindow(
    "Write your password down",
    {},
    buttons = { Press("I wrote it down", onNoted, Modifier.fillMaxWidth(), PressKind.MAIN) },
) {
    Text("You need these three for a PC, or to type them on another phone. The password is shown only now.", style = Words.text)
    KeyValue("Server", server.removePrefix("https://").removeSuffix(":${Address.DEFAULT_PORT}"))
    KeyValue("Name", got.person)
    KeyValue("Password", got.password)
}

@Composable
internal fun BackRow(label: String, onClick: () -> Unit) = Column {
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick).heightIn(min = 48.dp).padding(horizontal = 12.dp),
        Arrangement.spacedBy(6.dp),
        Alignment.CenterVertically,
    ) {
        Icon(Signs.back, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.onSurface)
        Text(label, style = Words.text)
    }
}

private fun keys(type: KeyboardType, action: ImeAction) =
    KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = type, imeAction = action)

/** The page of a phone that has no server yet: the camera, or else by hand. [client] is the VPN that is here already. */
@Composable
private fun LoginPage(login: Login, client: String?, host: PhoneHost, model: MainViewModel, modifier: Modifier) {
    val context = LocalContext.current
    val camera = remember { hasCamera(context) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    val typing = login.who || login.typing || !camera
    Box(modifier) {
        when {
            typing -> TypePage(login, if (camera) "Scan the code instead" else if (client != null) "Cancel" else "", host, model)
            scanning -> ScanPage(
                onFound = {
                    scanning = false
                    model.scanned(it)
                },
                onType = {
                    scanning = false
                    model.type(true)
                },
                onClose = { scanning = false },
            )
            else -> {
                val update by host.updater.ui.collectAsStateWithLifecycle()
                StartPage(
                    problem = login.problem,
                    busy = login.busy,
                    back = client != null,
                    onSettings = host.settings,
                    onScan = { scanning = true },
                    onType = { model.type(true) },
                    onBack = model::back,
                    news = if (update.release == null) null else ({ Panel { AppVersion(host.updater) } }),
                )
            }
        }
    }
}

/** Nothing but the logo and one button. [news] is there when this app itself has a new version. */
@Composable
internal fun StartPage(
    problem: String?, busy: Boolean, back: Boolean, onSettings: () -> Unit, onScan: () -> Unit, onType: () -> Unit, onBack: () -> Unit,
    news: (@Composable () -> Unit)? = null,
) = BoxWithConstraints(Modifier.fillMaxSize()) {
    val tall = maxHeight
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).heightIn(min = tall), horizontalAlignment = Alignment.CenterHorizontally) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp), Arrangement.End) { SignButton(Signs.settings, "Settings of this phone", onSettings) }
        Spacer(Modifier.weight(1f))
        Column(Modifier.widthIn(max = 400.dp).fillMaxWidth().padding(horizontal = 32.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Logo(104.dp)
            Text("OpsDesk VPN", Modifier.padding(top = 24.dp).semantics { heading() }, textAlign = TextAlign.Center, style = Words.status)
            Spacer(Modifier.height(48.dp))
            BigPress(if (busy) "One moment…" else "Scan the code", Signs.scan, busy, onScan)
            Press("Enter it by hand", onType, Modifier.padding(top = 8.dp), PressKind.LINK, enabled = !busy)
            if (back) Press("Cancel", onBack, kind = PressKind.LINK, enabled = !busy)
        }
        Column(Modifier.widthIn(max = 460.dp).padding(horizontal = 20.dp, vertical = 16.dp), Arrangement.spacedBy(12.dp)) {
            problem?.let { Notice(Tone.BAD, "Not done", it) }
            news?.invoke()
        }
        Spacer(Modifier.weight(1.2f))
    }
}

/** By hand: the link of the invitation or the server, then the name and the password. [other] is the way back, "" when there is none. */
@Composable
private fun TypePage(login: Login, other: String, host: PhoneHost, model: MainViewModel) = Box(Modifier.fillMaxSize().imePadding(), Alignment.TopCenter) {
    var server by rememberSaveable(login.server) { mutableStateOf(login.server) }
    var name by rememberSaveable(login.name) { mutableStateOf(login.name) }
    var password by remember { mutableStateOf("") } // not kept anywhere
    var shown by remember { mutableStateOf(false) }
    Column(
        Modifier.widthIn(max = 460.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 12.dp),
        Arrangement.spacedBy(12.dp),
    ) {
        FirstTop(host.settings)
        Text("Connect this phone", Modifier.padding(top = 12.dp).semantics { heading() }, style = Words.page)
        Panel {
            if (!login.who) {
                val next = { if (server.isNotBlank()) model.find(server) }
                Field("Invitation link or server", server, { server = it }, keys(KeyboardType.Uri, ImeAction.Go), enabled = !login.busy, onDone = next)
                Quiet("Paste the link of your invitation. No link? Type the address of the server, like vpn.example.com. Whoever runs it gives you that, with your name and password.")
                login.note?.let { Notice(null, "From an invitation", it) }
                login.problem?.let { Notice(Tone.BAD, "Not done", it) }
                Press(if (login.busy) "Looking for the server…" else "Next", next, Modifier.fillMaxWidth(), PressKind.MAIN, server.isNotBlank(), login.busy)
                if (other.isNotEmpty()) Press(other, model::back, Modifier.fillMaxWidth(), enabled = !login.busy)
            } else {
                val go = { model.signIn(name, password) }
                Quiet("Server: ${login.server}")
                Field("Name", name, { name = it }, keys(KeyboardType.Text, ImeAction.Next), enabled = !login.busy)
                Field("Password", password, { password = it }, keys(KeyboardType.Password, ImeAction.Go), enabled = !login.busy, hidden = !shown, onDone = go)
                Press(if (shown) "Hide the password" else "Show the password", { shown = !shown }, kind = PressKind.LINK)
                login.problem?.let { Notice(Tone.BAD, "Not done", it) }
                Press(if (login.busy) "Connecting…" else "Connect", go, Modifier.fillMaxWidth(), PressKind.MAIN, busy = login.busy)
                Press("Another server", model::back, Modifier.fillMaxWidth(), enabled = !login.busy)
            }
        }
    }
}
