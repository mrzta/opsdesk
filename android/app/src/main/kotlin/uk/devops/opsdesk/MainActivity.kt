package uk.devops.opsdesk

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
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
import androidx.core.content.ContextCompat
import androidx.core.graphics.drawable.toDrawable
import androidx.core.net.toUri
import androidx.core.view.isInvisible
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay

class MainActivity : ComponentActivity(), DeskWindow {
    private val model: MainViewModel by viewModels()
    private val desk by lazy { Desk(this, model) }

    private val picker = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { desk.picked(it) }

    // Here and not on the page: the page is taken down while the app is locked, and its answer would be lost.
    private var vpnFile by mutableStateOf<Uri?>(null)
    private val vpnFilePicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) {
        if (it != null) {
            vpnFile = it
            if (model.ui.value.section.isEmpty()) model.openPhone() // Android had ended the app meanwhile
        }
    }

    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        // Nothing to do: what needed it looks again the next time.
    }

    private val gate by lazy { Unlock.gate(this) }
    private val unlock = UnlockAsk(this)
    private var said by mutableStateOf("") // why it is still locked

    /** The screens have been opened; from then on they are kept while the app is locked, only out of sight. */
    private var opened by mutableStateOf(false)
    private var askNow = false // Android's window opens by itself once each time the app comes to the front
    private var wantsExit = false
    private var drawnLocked = false // what is in the window now is the lock
    private var touchedMs = 0L

    override val activity: Activity get() = this

    override fun pickFiles(intent: Intent) = picker.launch(intent)

    /** Back from the first of the screens goes to the page the app opened with. */
    override fun leave() {
        model.openPhone()
    }

    override fun askStorage() = permission.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Every page is dark, so the icons in the bars above and below it are light.
        val bars = SystemBarStyle.dark(Color.TRANSPARENT)
        enableEdgeToEdge(bars, bars)
        window.setBackgroundDrawable(DeskBridge.colour(app.store.scheme).toDrawable()) // seen while the rest is hidden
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
                    opened = true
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
            val message = remember(phone.on, phone.client, ui.section, ui.row) {
                DeskBridge.host(phone.on, ui.section, BuildConfig.VERSION_NAME, ui.row, phone.client)
            }
            LaunchedEffect(message, ui.asked) { desk.tell(message) }
            LaunchedEffect(ui.allowUpdates, locked) { if (ui.allowUpdates && !locked) allowUpdates() }
            LaunchedEffect(ui.link, locked) { if (ui.link == Link.OK && !locked) askForNotes() }

            LaunchedEffect(ui.link, ui.server) {
                lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                    while (true) {
                        app.watch.refresh(model.api())
                        delay(WATCH_MS)
                    }
                }
            }
            val host = remember {
                PhoneHost(
                    vpn = app.vpn, updater = app.updater, watch = app.watch, api = model::api, server = { model.ui.value.server },
                    open = { model.open(it) }, signOut = { model.signOut() }, changeServer = { model.otherServer() }, forget = model::forgetServer,
                    unlock = UnlockHost(gate.on, ::toggleLock, ::addPasskey),
                    vpnFile = VpnFileHost({ vpnFile }, { vpnFile = null }, { vpnFilePicker.launch(arrayOf("*/*")) }),
                )
            }
            ParityTheme(ui.scheme, ui.server != null) {
                if (opened || !locked) App(ui, desk, host, model, locked) { moveTaskToBack(true) }
                if (locked) UnlockScreen(said, ::askToUnlock, ::usePassword)
                ui.offer?.takeIf { !locked }?.let { offer -> UnlockOfferDialog(offer, { accept(offer) }, { model.closeOffer(offer) }) }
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

    /** The other way in, also without a screen lock: the sign-in here goes, and with it all there was to see. */
    private fun usePassword() {
        opened = false // the screens are taken down now, not after the lock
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

    private fun accept(offer: UnlockOffer) {
        model.closeOffer(offer)
        if (!offer.lock) {
            addPasskey()
            return
        }
        unlock.ask("Lock OpsDesk VPN from now on") { ok, text ->
            if (ok) {
                chooseLock(true)
                if (offer.passkey) addPasskey()
            } else {
                model.say(text.ifEmpty { "Not switched on." } + " You can still do it in Settings, This phone.")
            }
        }
    }

    private fun addPasskey() {
        model.closePhone()
        desk.addPasskey()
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

    override fun onUserInteraction() {
        super.onUserInteraction()
        touchedMs = SystemClock.elapsedRealtime()
    }

    /** With an accessibility service a tap can arrive without a touch; the page's script then is the one that knows. */
    override fun mayUsePasskey(): Boolean {
        val tapped = SystemClock.elapsedRealtime() - touchedMs <= TOUCH_MS ||
            getSystemService(AccessibilityManager::class.java)?.isEnabled == true
        return tapped && !gate.locked.value && lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
    }

    // ------------------------------------------------------------ where to go

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        follow(intent)
    }

    /** From a notification or the menu of the app icon. Any app can send these, so they only ever open a page. */
    private fun follow(intent: Intent) {
        val shared = DeskMoreFiles.readIncomingShares(intent, packageName)
        if (shared.isNotEmpty()) return desk.offer(shared.map { it.uriString.toUri() })
        when (intent.getStringExtra(ShortcutLogic.EXTRA_PLACE)) {
            ShortcutLogic.PLACE_EXIT -> if (gate.locked.value) wantsExit = true else openExit()
            ShortcutLogic.PLACE_PHONE -> model.openPhone()
            ShortcutLogic.PLACE_ALERTS -> model.open(ShortcutLogic.PLACE_ALERTS)
            else -> model.open(intent.getStringExtra(Notes.PLACE))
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
        if (gate.locked.value) desk.lockAway()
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
        val waiting = app.updater.ui.value.release != null && app.updater.allowed() && app.watch.mayInstallAlone()
        if (!isChangingConfigurations && waiting && !app.busy) UpdateJob.soon(this)
    }

    private fun allowUpdates() {
        model.askedToAllow()
        try {
            startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, "package:$packageName".toUri()))
        } catch (_: ActivityNotFoundException) {
            model.say("Allow OpsDesk VPN to install apps in Android's settings.")
        }
    }

    /** Once, after the first sign-in: before that there is nothing to be told about. */
    private fun askForNotes() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || app.store.askedNotes) return
        if (PhonePrefs(this).notificationPermissionAsked) return // already asked on "This phone"
        app.store.askedNotes = true
        val notes = Manifest.permission.POST_NOTIFICATIONS
        if (ContextCompat.checkSelfPermission(this, notes) != PackageManager.PERMISSION_GRANTED) permission.launch(notes)
    }

    private companion object {
        const val LOOK_MS = 2_000L
        const val WATCH_MS = 30_000L
        const val TOUCH_MS = 60_000L
    }
}
