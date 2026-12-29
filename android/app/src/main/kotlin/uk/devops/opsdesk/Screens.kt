package uk.devops.opsdesk

import android.content.ActivityNotFoundException
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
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
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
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
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Three pages: the one that connects this phone, the VPN, and the settings of this phone. */
@Composable
fun App(ui: Ui, phone: PhoneVpn, host: PhoneHost, model: MainViewModel, leave: () -> Unit) = Surface(Modifier.fillMaxSize()) {
    Column(Modifier.safeDrawingPadding()) {
        val fill = Modifier.weight(1f).fillMaxWidth()
        if (ui.settings) {
            BackHandler { model.settings(false) }
            BackRow("Back") { model.settings(false) }
            PhonePage(host, settings = true, connect = false, fill)
        } else if (phone.client == null || ui.login.open) {
            BackHandler { if (ui.login.busy) Unit else if (ui.login.who || phone.client != null) model.back() else leave() }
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
                    "through that VPN.",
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
    Text("You need these three to connect another phone or a PC. The password is shown only now.", style = Words.text)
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

/** First the server, then the name and the password. [client] is the VPN that is here already. */
@Composable
private fun LoginPage(login: Login, client: String?, host: PhoneHost, model: MainViewModel, modifier: Modifier) = Box(modifier.imePadding(), Alignment.TopCenter) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var server by rememberSaveable(login.server) { mutableStateOf(login.server) }
    var name by rememberSaveable(login.name) { mutableStateOf(login.name) }
    var password by remember { mutableStateOf("") } // not kept anywhere
    var shown by remember { mutableStateOf(false) }
    var file by remember { mutableStateOf<PendingImport?>(null) }
    var problem by remember(login) { mutableStateOf(login.problem) }

    val picked = host.vpnFile.picked()
    LaunchedEffect(picked) {
        if (picked == null) return@LaunchedEffect
        withContext(Dispatchers.IO) { readWireGuardFile(context, picked) }.onSuccess { file = it }.onFailure {
            problem = it.message ?: "Could not read that file."
            host.vpnFile.taken()
        }
    }

    Column(
        Modifier.widthIn(max = 460.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 12.dp),
        Arrangement.spacedBy(12.dp),
    ) {
        FirstTop(host.settings)
        Text("Connect this phone", Modifier.padding(top = 12.dp).semantics { heading() }, style = Words.page)
        Panel {
            if (!login.who) {
                val next = { if (server.isNotBlank()) model.find(server) }
                Field("Server", server, { server = it }, keys(KeyboardType.Uri, ImeAction.Go), enabled = !login.busy, onDone = next)
                Quiet("Paste the link of your invitation. No link? Type the address of the server, like vpn.example.com. Whoever runs it gives you that, with your name and password.")
                login.note?.let { Notice(null, "From an invitation", it) }
                problem?.let { Notice(Tone.BAD, "Not done", it) }
                Press(if (login.busy) "Looking for the server…" else "Next", next, Modifier.fillMaxWidth(), PressKind.MAIN, server.isNotBlank(), login.busy)
                if (client != null) Press("Cancel", model::back, Modifier.fillMaxWidth(), enabled = !login.busy)
            } else {
                val go = { model.signIn(name, password) }
                Quiet("Server: ${login.server}")
                Field("Name", name, { name = it }, keys(KeyboardType.Text, ImeAction.Next), enabled = !login.busy)
                Field("Password", password, { password = it }, keys(KeyboardType.Password, ImeAction.Go), enabled = !login.busy, hidden = !shown, onDone = go)
                Press(if (shown) "Hide the password" else "Show the password", { shown = !shown }, kind = PressKind.LINK)
                problem?.let { Notice(Tone.BAD, "Not done", it) }
                Press(if (login.busy) "Connecting…" else "Connect", go, Modifier.fillMaxWidth(), PressKind.MAIN, busy = login.busy)
                Press("Another server", model::back, Modifier.fillMaxWidth(), enabled = !login.busy)
            }
        }
        if (!login.who && !login.busy) {
            Press("No name and password? Use a WireGuard file", {
                try {
                    host.vpnFile.pick()
                } catch (_: ActivityNotFoundException) {
                    problem = "There is no app on this phone to choose a file with."
                }
            }, kind = PressKind.LINK)
        }
        Panel { AppVersion(host.updater) }
    }

    file?.let { found ->
        val done = {
            file = null
            host.vpnFile.taken()
        }
        ImportConfirmDialog(found, client, onConfirm = { chosen ->
            done()
            scope.launch {
                try {
                    model.useFile(chosen, found.settings)
                } catch (e: ApiError) {
                    problem = e.message ?: "The VPN file could not be used."
                }
            }
        }, onClose = done)
    }
}
