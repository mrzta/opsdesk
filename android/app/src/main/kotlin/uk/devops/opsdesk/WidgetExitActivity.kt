package uk.devops.opsdesk

import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch

/**
 * Small transparent dialog-like activity opened from the VPN widget's exit node row.
 * Reuses [ExitController] and [ExitPickerDialog] so behaviour matches "This phone" exactly.
 */
class WidgetExitActivity : ComponentActivity() {
    private val gate by lazy { Unlock.gate(this) }
    private val unlock = UnlockAsk(this)
    private var said by mutableStateOf("") // why it is still locked
    private var askNow = true

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val store = app.store
        val vpn = app.vpn
        val prefs = PhonePrefs(this)
        val exitController = app.exits
        val api = createApi(store)
        // What an earlier change led to would stand here instead of the list. Not after turning the phone.
        if (savedInstanceState == null) exitController.clearMessage()

        setContent {
            val phone by vpn.phone.collectAsStateWithLifecycle()
            val exitState by exitController.ui.collectAsStateWithLifecycle()
            val client = phone.client
            val rememberedApi = remember(api) { api }

            val locked by gate.locked.collectAsState()
            val lifecycle = LocalLifecycleOwner.current

            LaunchedEffect(locked) {
                if (locked) {
                    lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                        if (askNow) askToUnlock()
                    }
                }
            }

            LaunchedEffect(client, rememberedApi, locked) {
                if (client != null && rememberedApi != null && !locked) {
                    exitController.seedLastKnown(client)
                    exitController.load(rememberedApi, client, vpn, allowAutoReload = true)
                    saveCookieIfActive(store, rememberedApi, exitController.ui.value.signedOut)
                    WidgetVpnProvider.updateAll(this@WidgetExitActivity)
                }
            }

            val runChange: (String) -> Unit = { target ->
                if (rememberedApi != null && client != null) {
                    // Not this window's own scope: turning the phone or leaving would stop the change halfway.
                    app.scope.launch {
                        exitController.choose(target, rememberedApi, client, vpn)
                        saveCookieIfActive(store, rememberedApi, exitController.ui.value.signedOut)
                    }
                }
            }

            val pendingConfirm = exitState.pendingConfirm
            val resultText = exitState.result

            ParityTheme(store.scheme, server = true) {
                when {
                    locked -> WidgetMessageDialog(
                        title = "OpsDesk VPN is locked",
                        text = said.ifEmpty { "Unlock it to choose an exit node, or open the app to sign in with your password instead." },
                        primaryLabel = "Unlock",
                        onPrimary = ::askToUnlock,
                        onClose = ::finish,
                    )
                    client == null -> WidgetMessageDialog(
                        title = "VPN is not set up",
                        text = "Set up this phone's VPN in the app first.",
                        primaryLabel = "Open app",
                        onPrimary = ::openAppAndFinish,
                        onClose = ::finish,
                    )
                    rememberedApi == null || exitState.signedOut -> {
                        val lastExit = remember(client) { prefs.lastExit(client) }
                        val message = when {
                            !lastExit.isNullOrEmpty() ->
                                "This phone last used $lastExit. Sign in to OpsDesk VPN to choose another exit node."
                            lastExit == "" ->
                                "This phone last used this server. Sign in to OpsDesk VPN to choose another exit node."
                            else -> "Sign in to OpsDesk VPN to choose an exit node for this phone."
                        }
                        WidgetMessageDialog(
                            title = "Sign in to choose an exit node",
                            text = message,
                            primaryLabel = "Open app",
                            onPrimary = ::openAppAndFinish,
                            onClose = ::finish,
                        )
                    }
                    pendingConfirm != null -> AlertDialog(
                        onDismissRequest = { if (!exitState.changing) exitController.dismissConfirm() },
                        title = { Text("Switch to ${pendingConfirm.label}?") },
                        text = { Text(pendingConfirm.warning) },
                        confirmButton = {
                            TextButton(
                                onClick = { runChange(pendingConfirm.node) },
                                enabled = !exitState.changing,
                            ) { Text("Choose ${pendingConfirm.label}") }
                        },
                        dismissButton = {
                            TextButton(
                                onClick = exitController::dismissConfirm,
                                enabled = !exitState.changing,
                            ) { Text("Cancel") }
                        },
                    )
                    resultText != null -> AlertDialog(
                        onDismissRequest = ::finish,
                        title = { Text("Exit node") },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(resultText)
                                exitState.error?.let { err ->
                                    Text(err, color = MaterialTheme.colorScheme.error)
                                }
                            }
                        },
                        confirmButton = {
                            TextButton(onClick = ::finish) { Text("Done") }
                        },
                    )
                    else -> {
                        val options = exitState.snapshot?.let { PhoneLogic.exitOptions(it, client) }.orEmpty()
                        ExitPickerDialog(
                            options = options,
                            busy = exitState.loading || exitState.changing || exitState.reloadingConfig,
                            error = exitState.error,
                            onSelect = { option ->
                                if (option.current) {
                                    finish()
                                } else if (exitController.requestChange(option.node, client, vpn)) {
                                    runChange(option.node)
                                }
                            },
                            onClose = {
                                if (!exitState.changing && !exitState.reloadingConfig) finish()
                            },
                            canClose = !exitState.changing && !exitState.reloadingConfig,
                        )
                    }
                }
            }
        }
    }

    private fun askToUnlock() {
        askNow = false
        unlock.ask("Unlock OpsDesk VPN") { ok, text ->
            said = text
            if (ok) gate.opened()
        }
    }

    override fun onStart() {
        super.onStart()
        gate.entered(SystemClock.elapsedRealtime())
    }

    override fun onStop() {
        super.onStop()
        gate.left(SystemClock.elapsedRealtime())
        unlock.stopped()
        // It must not come back with the list in it. A change that is under way goes on without this window.
        if (gate.on.value && !isChangingConfigurations && !unlock.outside) finish()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        app.exits.clearMessage()
    }

    private fun createApi(store: SessionStore): Api? {
        val address = store.address ?: return null
        // The screens' cookie is renewed all the time; the saved one can have run out while they were open.
        val cookie = DeskCookies.get(address) ?: store.cookie ?: return null
        return Api(address, store.pin, cookie)
    }

    /** Not after a sign-out, or for another server, that came in between. */
    private fun saveCookieIfActive(store: SessionStore, api: Api, signedOut: Boolean) {
        if (signedOut || store.address != api.base || store.cookie == null) return
        api.cookie?.takeIf { it.isNotEmpty() }?.let { store.cookie = it }
    }

    private fun openAppAndFinish() {
        startActivity(
            Intent(this, MainActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            ),
        )
        finish()
    }
}

@Composable
private fun WidgetMessageDialog(
    title: String,
    text: String,
    primaryLabel: String,
    onPrimary: () -> Unit,
    onClose: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(title) },
        text = { Text(text) },
        confirmButton = { TextButton(onClick = onPrimary) { Text(primaryLabel) } },
        dismissButton = { TextButton(onClick = onClose) { Text("Close") } },
    )
}
