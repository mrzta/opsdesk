package uk.devops.opsdesk

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.flow.StateFlow

/** What "This phone" needs for the lock. */
class UnlockHost(val on: StateFlow<Boolean>, val toggle: () -> Unit)

/** All there is to see while the app is locked. */
@Composable
fun UnlockScreen(said: String, passwordToo: Boolean, onUnlock: () -> Unit, onPassword: () -> Unit) {
    var sure by remember { mutableStateOf(false) }
    Surface(Modifier.fillMaxSize().semantics { paneTitle = "OpsDesk VPN is locked" }) {
        Box(Modifier.fillMaxSize().safeDrawingPadding(), Alignment.Center) {
            Column(
                Modifier.widthIn(max = 460.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 24.dp),
                Arrangement.spacedBy(12.dp),
                Alignment.CenterHorizontally,
            ) {
                Icon(Signs.shield, null, Modifier.size(48.dp), tint = MaterialTheme.colorScheme.secondary)
                Text("OpsDesk VPN is locked", Modifier.semantics { heading() }, style = Words.page)
                Quiet("This phone's VPN keeps working.")
                if (said.isNotEmpty()) Notice(Tone.BAD, "Not unlocked", said)
                Press("Unlock", onUnlock, Modifier.fillMaxWidth(), PressKind.MAIN)
                if (passwordToo) Press("Sign in with password instead", { sure = true }, Modifier.fillMaxWidth())
            }
        }
    }
    if (sure && passwordToo) {
        Ask(
            title = "Sign in with your password?",
            text = "This signs you out on this phone: the VPN is switched off, and its connection is deleted. To connect again you need the server, your name and your password.",
            yes = "Sign out",
            onYes = {
                sure = false
                onPassword()
            },
            onClose = { sure = false },
        )
    }
}

/** On "This phone": the lock's switch. */
@Composable
internal fun UnlockGroup(
    on: Boolean,
    possible: Boolean,
    onToggle: () -> Unit,
) = Group("Fingerprint or face") {
    if (possible || on) {
        SwitchRow(
            "Open the app with it",
            "Asks when you open the app, and after a minute away. The VPN, the tile and the widget's button work without it.",
            on,
        ) { onToggle() }
    } else {
        SettingRow("Open the app with it", "Needs Android 9 or newer, and a fingerprint or a strong face unlock set up in Android's settings.", "Off")
    }
}
