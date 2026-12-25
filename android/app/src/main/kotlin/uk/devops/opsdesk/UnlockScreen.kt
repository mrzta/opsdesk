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

/** What "This phone" needs for the lock and the passkey. */
class UnlockHost(val on: StateFlow<Boolean>, val toggle: () -> Unit, val addPasskey: () -> Unit)

/** All there is to see while the app is locked. */
@Composable
fun UnlockScreen(said: String, onUnlock: () -> Unit, onPassword: () -> Unit) {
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
                Press("Sign in with password instead", { sure = true }, Modifier.fillMaxWidth())
            }
        }
    }
    if (sure) {
        Ask(
            title = "Sign in with your password?",
            text = "This signs you out on this phone. You then need your password and code. This phone's VPN stays as it is.",
            yes = "Sign out",
            onYes = {
                sure = false
                onPassword()
            },
            onClose = { sure = false },
        )
    }
}

/** The one question after a complete sign-in. */
@Composable
fun UnlockOfferDialog(offer: UnlockOffer, onYes: () -> Unit, onNo: () -> Unit) = OwnWindow(
    if (offer.lock) "Open OpsDesk with your fingerprint or face?" else "Sign in with your fingerprint or face?",
    onNo,
    buttons = {
        Presses { side ->
            Press("Not now", onNo, side)
            Press("Yes", onYes, side, PressKind.MAIN)
        }
    },
) {
    if (offer.lock) {
        Text(
            "The app then asks for it when you open it, and after a minute away. Your phone's screen lock works too.",
            style = Words.text,
        )
    }
    if (offer.passkey) {
        Text(
            (if (offer.lock) "This phone also gets a passkey: next time" else "This phone gets a passkey: next time") +
                " you sign in with your fingerprint or face, without password and code. To add it, the server asks for " +
                "your password and a new code once more.",
            style = Words.text,
        )
        Quiet("The passkey belongs to this phone. It is not copied to your Google account.")
    }
    Quiet("You can change this in Settings, This phone.")
}

/** On "This phone": the lock's switch. The passkey has its place in the Account group. */
@Composable
internal fun UnlockGroup(
    on: Boolean,
    possible: Boolean,
    onToggle: () -> Unit,
) = Group("Fingerprint or face", quiet = true) {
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
