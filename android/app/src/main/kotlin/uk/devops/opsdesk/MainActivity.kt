package uk.devops.opsdesk

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.View
import android.view.WindowManager
import android.view.inspector.WindowInspector
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.net.toUri
import androidx.core.view.isInvisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay

class MainActivity : ComponentActivity() {
    private val model: MainViewModel by viewModels()

    // Here and not on the page: the page is taken down while the app is locked, and its answer would be lost.
    private var vpnFile by mutableStateOf<Uri?>(null)
    private val vpnFilePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) {
        if (it != null) vpnFile = it
    }

    private val gate by lazy { Unlock.gate(this) }
    private val unlock = UnlockAsk(this)
    private var said by mutableStateOf("") // why it is still locked

    private var askNow = false // Android's window opens by itself once each time the app comes to the front
    private var wantsExit = false
    private var drawnLocked = false // what is in the window now is the lock
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Every page is dark, so the icons in the bars above and below it are light.
        val bars = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT)
        enableEdgeToEdge(bars, bars)
        window.setBackgroundDrawableResource(R.color.page) // seen while the rest is hidden
        if (savedInstanceState == null) gate.fresh()
        hideFromRecents()
        if (savedInstanceState == null) follow(intent)
        setContent {
            val ui by model.ui.collectAsStateWithLifecycle()
            val phone by model.phone.collectAsStateWithLifecycle()
            val locked by gate.locked.collectAsState()
            val lifecycle = LocalLifecycleOwner.current
            SideEffect {
                drawnLocked = locked
                showAgain()
            }
            LaunchedEffect(locked) {
                if (locked) {
                    lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                        if (askNow) askToUnlock()
                    }
                } else {
                    if (wantsExit) openExit()
                }
            }
            LaunchedEffect(phone.on) {
                if (phone.on) {
                    lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                        while (true) {
                            model.lookAtPhone()
                            delay(LOOK_MS)
                        }
                    }
                }
            }
            LaunchedEffect(ui.link) {
                ui.link?.let {
                    openInBrowser(it)
                    model.linkOpened()
                }
            }
            val host = remember {
                PhoneHost(
                    vpn = app.vpn, updater = app.updater, server = { app.store.server }, person = { app.store.person },
                    web = { app.store.address?.let(::openInBrowser) }, signOut = { model.signOut() }, otherServer = model::otherServer,
                    settings = { model.settings(true) }, connected = model::connected,
                    unlock = UnlockHost(gate.on, ::toggleLock),
                    vpnFile = VpnFileHost({ vpnFile }, { vpnFile = null }, { vpnFilePicker.launch(arrayOf("*/*")) }),
                )
            }
            ParityTheme {
                if (locked) UnlockScreen(said, ::askToUnlock, ::usePassword) else App(ui, phone, host, model) { moveTaskToBack(true) }
            }
        }
    }

    // ------------------------------------------------------------ the lock

    private fun askToUnlock() {
        askNow = false
        unlock.ask("Unlock OpsDesk VPN") { ok, text ->
            askNow = false // coming back from Android's page for the screen lock is not a new start
            said = text
            if (ok) gate.opened()
        }
    }

    /** The other way in, also without a screen lock: the connection here goes, and with it all there was to see. */
    private fun usePassword() {
        vpnFile = null
        wantsExit = false
        model.signOut {
            said = ""
            gate.opened()
        }
    }

    private fun toggleLock() {
        val on = !gate.on.value
        if (!on && !UnlockPhone.hasScreenLock(this)) {
            chooseLock(false) // nothing left to ask with; whoever is in here now came in before that, or with the password
            return
        }
        unlock.ask(if (on) "Lock OpsDesk VPN from now on" else "Stop locking OpsDesk VPN") { ok, text ->
            if (ok) chooseLock(on) else if (text.isNotEmpty()) model.say(text)
        }
    }

    private fun chooseLock(on: Boolean) {
        Unlock.choose(this, on)
        hideFromRecents()
    }

    /** Everything that is the server's, and not this phone's, is done on its web page. */
    private fun openInBrowser(address: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, address.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))
        } catch (_: ActivityNotFoundException) {
            model.say("There is no browser on this phone. Open the web page of your server on a PC.")
        }
    }

    /** Android's picture of the app in the list of recent apps stays empty. Before Android 13 that also stops screenshots. */
    private fun hideFromRecents() {
        val on = gate.on.value
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(!on)
        } else if (on) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    /**
     * On the way out everything is hidden, so that nothing of it is drawn first on the way back. It is shown again when
     * the app is still open, or when the lock is what stands there now.
     */
    private fun hideAll() {
        findViewById<View>(android.R.id.content).isInvisible = true
        showDialogs(false)
    }

    private fun showAgain() {
        if (gate.locked.value && !drawnLocked) return // drawing the lock calls this again, with the app's dialogs gone
        findViewById<View>(android.R.id.content).isInvisible = false
        showDialogs(true)
    }

    /** Dialogs are windows of their own, over the content. Android 9 can't list them: there one can show for a moment. */
    private fun showDialogs(on: Boolean) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        WindowInspector.getGlobalWindowViews().filter { it !== window.decorView && isOwn(it.context) }.forEach { it.isInvisible = !on }
    }

    private fun isOwn(context: Context): Boolean =
        generateSequence(context) { (it as? ContextWrapper)?.baseContext }.any { it === this }

    // ------------------------------------------------------------ where to go

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        follow(intent)
    }

    /** From the menu of the app icon, the widget or the page of an invitation. Any app can send these, so they only ever open a page. */
    private fun follow(intent: Intent) {
        // Opened again from the list of recent apps, Android sends the old link once more.
        val old = intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0
        if (!old) intent.dataString?.let(model::opened)
        when (intent.getStringExtra(ShortcutLogic.EXTRA_PLACE)) {
            ShortcutLogic.PLACE_EXIT -> if (gate.locked.value) wantsExit = true else openExit()
            ShortcutLogic.PLACE_PHONE -> model.settings(false)
        }
    }

    private fun openExit() {
        wantsExit = false
        startActivity(Intent(this, WidgetExitActivity::class.java))
    }

    override fun onStart() {
        super.onStart()
        app.onScreen = true
        gate.entered(SystemClock.elapsedRealtime())
        askNow = true
        showAgain()
    }

    override fun onResume() {
        super.onResume()
        model.resumed()
    }

    override fun onStop() {
        super.onStop()
        app.onScreen = false
        gate.left(SystemClock.elapsedRealtime())
        unlock.stopped()
        if (gate.on.value) hideAll()
        val waiting = app.updater.ui.value.release != null && app.updater.allowed() && ParityPrefs(this).autoUpdate
        if (!isChangingConfigurations && waiting) UpdateJob.soon(this)
    }

    private companion object {
        const val LOOK_MS = 2_000L
    }
}
