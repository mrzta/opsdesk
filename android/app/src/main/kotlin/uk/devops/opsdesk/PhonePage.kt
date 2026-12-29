package uk.devops.opsdesk

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import java.io.ByteArrayOutputStream
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What the pages need from the app. */
class PhoneHost(
    val vpn: Vpn, val updater: Updater, val server: () -> Server?, val person: () -> String?, val web: () -> Unit, val signOut: () -> Unit,
    val otherServer: () -> Unit, val settings: () -> Unit, val connected: () -> Unit, val unlock: UnlockHost, val vpnFile: VpnFileHost,
)

/** The VPN file that was picked. It waits in the window until this page is there to read it, also behind the lock. */
class VpnFileHost(val picked: () -> Uri?, val taken: () -> Unit, val pick: () -> Unit)

private const val MAX_CONF_BYTES = 64 * 1024
private const val LOOK_INTERVAL_MS = 2_000L
private const val CLOCK_INTERVAL_MS = 5_000L
private const val EXITS_INTERVAL_MS = 30_000L
private const val NOT_ALLOWED =
    "Android did not allow the VPN. Tap the round button again and choose OK. If Android asks nothing, another VPN app is set as Always-on VPN."

/** The VPN of this phone, or the settings of this phone. [connect]: it has just been set up, so switch it on. */
@Composable
fun PhonePage(host: PhoneHost, settings: Boolean, connect: Boolean, modifier: Modifier = Modifier) {
    var details by remember(settings) { mutableStateOf(false) } // the rest about the VPN, behind the first page
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current

    val exitController = context.app.exits

    val phone by host.vpn.phone.collectAsStateWithLifecycle()
    val exitState by exitController.ui.collectAsStateWithLifecycle()
    val update by host.updater.ui.collectAsStateWithLifecycle()

    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var hasFinger by remember { mutableStateOf(UnlockPhone.hasFinger(context)) }
    val lockOn by host.unlock.on.collectAsStateWithLifecycle()

    val prefs = remember { ParityPrefs(context) }
    var autoUpdate by remember { mutableStateOf(prefs.autoUpdate) }
    var showExits by remember(settings) { mutableStateOf(false) }
    var showDevices by remember(settings) { mutableStateOf(false) }
    var copied by remember(showDevices) { mutableStateOf("") }
    var carOutside by remember { mutableStateOf(host.vpn.wantsCarOutside()) }
    var showSignOut by remember { mutableStateOf(false) }
    var showAbout by remember { mutableStateOf(false) }
    var allowVpn by remember { mutableStateOf<Intent?>(null) } // Android's own question, once it was explained
    var pageMessage by remember { mutableStateOf<String?>(null) }
    var pageError by remember { mutableStateOf<String?>(null) }

    // A report counts only for the connection it was made of.
    var leakReport by remember(phone.on, phone.client, phone.connectedSinceMs) { mutableStateOf<LeakReport?>(null) }
    var checkingLeaks by remember { mutableStateOf(false) }

    // The exit node is this phone's own choice: nobody has to sign in for it.
    val exitApi = remember(phone.client, phone.on, phone.connectedSinceMs) { DeviceApi.of(host.vpn, host.server()?.address) }
    val server = host.server()

    /** Public addresses of the exit nodes of this server, as far as it knows them. */
    var addresses by remember(host.server()?.address) { mutableStateOf(emptyMap<String, String>()) }

    /** What the last reading of the exit nodes said, to tell it from what went wrong with a change. */
    var unread by remember { mutableStateOf(exitController.ui.value.error) }

    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) host.vpn.switch(true) else pageError = NOT_ALLOWED
    }

    // In the app's own scope: leaving the page must not stop it halfway.
    val readExits: () -> Unit = {
        context.app.scope.launch {
            exitController.load(exitApi, host.vpn.phone.value.client, host.vpn, allowAutoReload = true)
            unread = exitController.ui.value.error
        }
    }

    // Away from home the server is only there once the VPN is. After that a node can go or come back at any time.
    LaunchedEffect(phone.client, exitApi, phone.answered) {
        exitController.seedLastKnown(phone.client)
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                val now = exitController.ui.value
                val untouched = now.error == null || now.error == unread
                if (untouched && !now.changing && now.pendingConfirm == null) readExits()
                delay(EXITS_INTERVAL_MS)
            }
        }
    }

    val nodes = exitState.snapshot?.exitNodes?.map { it.name }.orEmpty()
    LaunchedEffect(exitApi, nodes) {
        if (exitApi == null || nodes.isEmpty()) return@LaunchedEffect
        addresses = addresses + withContext(Dispatchers.IO) { ParityExit.addresses(exitApi) }
    }

    // What Android's own settings may have changed meanwhile.
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                hasFinger = UnlockPhone.hasFinger(context)
                nowMs = System.currentTimeMillis()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(phone.on) {
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                nowMs = System.currentTimeMillis()
                delay(if (phone.on) LOOK_INTERVAL_MS else CLOCK_INTERVAL_MS)
            }
        }
    }

    val switchOn: () -> Unit = {
        allowVpn = VpnService.prepare(context)
        if (allowVpn == null) host.vpn.switch(true)
    }
    val connectOrDisconnect: () -> Unit = {
        pageError = null
        pageMessage = null
        if (phone.on) host.vpn.switch(false) else switchOn()
    }

    LaunchedEffect(connect) {
        if (connect) {
            host.connected()
            switchOn()
        }
    }

    val launchExitChange: (String) -> Unit = { target ->
        val currentApi = exitApi
        val client = phone.client
        if (currentApi != null && client != null) {
            context.app.scope.launch { exitController.choose(target, currentApi, client, host.vpn) }
        } else {
            exitController.dismissConfirm()
        }
    }

    BoxWithConstraints(modifier.fillMaxSize().imePadding().semantics { paneTitle = if (settings) "This phone" else "VPN" }, contentAlignment = Alignment.TopCenter) {
        val wide = maxWidth > 600.dp
        BackHandler(details) { details = false }
        key(settings, details) { // each page has its own place to scroll to
            Column(
                Modifier
                    .widthIn(max = 760.dp)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = if (wide) 24.dp else if (settings) 12.dp else 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (settings) {
                    Text("This phone", Modifier.semantics { heading() }, style = Words.page)
                } else if (details) {
                    BackRow("VPN") { details = false }
                    Text("Protection and settings", Modifier.semantics { heading() }, style = Words.page)
                } else {
                    FirstTop(host.settings)
                    phone.client?.let { client ->
                        val (listed, lost) = ParityLogic.exitNow(exitState, client)
                        val exit = phone.exit?.ifEmpty { null } ?: listed.takeIf { phone.exit == null }
                        FirstButton(
                            FirstLogic.words(phone, nowMs, exitState.reloadingConfig), phone.on,
                            turning = phone.busy || phone.on && !phone.answered && !phone.silent && phone.error == null, connectOrDisconnect,
                        )
                        if (phone.on && phone.silent) {
                            Press("Disconnect and use another server", host.otherServer, Modifier.fillMaxWidth())
                        } else if (!phone.on && phone.error != null) {
                            Press("Use another server", host.otherServer, Modifier.fillMaxWidth())
                        }
                        if (ParityLogic.waitsLong(phone, nowMs)) {
                            Press("Go out through your server", {
                                if (exitApi != null) launchExitChange("") else context.app.scope.launch { host.vpn.goStraight(null) }
                            }, Modifier.fillMaxWidth(), enabled = !exitState.changing)
                        }
                        Panel(Modifier.padding(top = 8.dp), inside = 0.dp) {
                            Column {
                                FirstRow(
                                    if (phone.on) "Going out through" else "Will go out through",
                                    FirstLogic.goingOut(exit, phone.traffic) + if (lost) ", not answering" else "",
                                    lost,
                                ) { showExits = true }
                                if (phone.on) FirstRow("Speed", FirstLogic.speedText(phone.rxSpeed, phone.txSpeed))
                                FirstRow("Websites see", FirstLogic.seen(phone, exit, addresses, remember(client) { host.vpn.serverAddress() }))
                                exitState.snapshot?.others?.takeIf { phone.on }?.let { FirstRow("Your devices", FirstLogic.others(it)) { showDevices = true } }
                                FirstRow("Protection and settings", "") { details = true }
                            }
                        }
                    }
                    Panel { AppVersion(host.updater) }
                }

                pageError?.let { Notice(Tone.BAD, "Not done", it) }
                pageMessage?.let { Notice(Tone.OK, "Done", it) }
                if (!settings && ParityLogic.mayPass(phone)) {
                    Notice(
                        Tone.WARN,
                        "One more step to let nothing out",
                        "While the VPN starts or switches, Android can let traffic past it for a moment. In Android's VPN settings, open " +
                            "OpsDesk VPN and turn on Always-on VPN and Block connections without VPN.",
                        "Open VPN settings",
                        {
                            if (!openSettings(context, Intent(Settings.ACTION_VPN_SETTINGS))) {
                                pageError = "Android's VPN settings could not be opened on this phone."
                            }
                        },
                    )
                }
                if (!settings && details) {
                    if (phone.client != null) {
                        val (exit, lost) = ParityLogic.exitNow(exitState, phone.client.orEmpty())
                        ParityFacts(phone, exit, lost)
                    }
                    ProtectionGroup(
                        phone = phone,
                        report = leakReport,
                        carOutside = phone.on && host.vpn.carIsOutside(),
                        checking = checkingLeaks,
                        onOpenVpnSettings = {
                            if (!openSettings(context, Intent(Settings.ACTION_VPN_SETTINGS))) {
                                pageError = "Android's VPN settings could not be opened on this phone."
                            }
                        },
                        onCheck = {
                            checkingLeaks = true
                            scope.launch {
                                leakReport = withContext(Dispatchers.IO) { host.vpn.checkLeaks() }
                                checkingLeaks = false
                            }
                        },
                    )
                    phone.client?.let { client ->
                        SetupGroup(phone, client, nowMs)
                    }
                } else if (settings) {
                    Group("Account") {
                        KeyValue("Server", server?.address?.substringAfter("://") ?: if (phone.client == null) "Not connected" else "From a WireGuard file")
                        host.person()?.let { KeyValue("Signed in as", it) }
                        if (phone.client != null) Press("Sign out…", { showSignOut = true }, small = true)
                        if (server != null) {
                            Quiet("Whoever runs the server finds people, devices and exit nodes on its web page. The browser warns there once, because the server made its own certificate: choose Advanced, then Continue.")
                            Press("Manage the server on its web page", host.web, kind = PressKind.LINK)
                        }
                    }
                    UnlockGroup(
                        on = lockOn,
                        possible = hasFinger,
                        onToggle = host.unlock.toggle,
                    )
                    CarGroup(carOutside, CarRule.installed(context), phone.busy) { on ->
                        carOutside = on
                        pageError = null
                        // In the app's own scope: the VPN may not stay off halfway.
                        context.app.scope.launch { host.vpn.putCarOutside(on)?.let { pageError = it } }
                    }
                    Group("This app") {
                        AppVersion(host.updater)
                        SwitchRow(
                            "Install updates by itself",
                            "Install new versions of the app when it is not on the screen.",
                            autoUpdate,
                        ) {
                            prefs.autoUpdate = it
                            autoUpdate = it
                        }
                        Press("About this app", { showAbout = true }, kind = PressKind.LINK)
                    }
                    val diagnostics = PhoneMoreLogic.diagnostics(
                        version = BuildConfig.VERSION_NAME,
                        model = Build.MODEL,
                        android = Build.VERSION.SDK_INT,
                        address = server?.address,
                        certificatePinned = server?.pin != null,
                        vpnClient = phone.client,
                        vpnWanted = context.app.store.vpnWanted,
                        vpnOn = phone.on,
                        answered = phone.answered,
                        alwaysOn = phone.alwaysOn,
                        lockdown = phone.lockdown,
                        updateAvailable = update.release?.version,
                    )
                    PhoneMoreCard(
                        onCopy = {
                            val clipboard = context.getSystemService(ClipboardManager::class.java)
                            clipboard?.setPrimaryClip(ClipData.newPlainText("OpsDesk VPN diagnostics", "$diagnostics\n\n${context.app.log.last()}"))
                            pageMessage = "Diagnostics copied."
                            pageError = null
                        },
                        onShare = {
                            try {
                                context.startActivity(
                                    Intent.createChooser(
                                        Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, "$diagnostics\n\n${context.app.log.last()}"),
                                        "Share OpsDesk diagnostics",
                                    ),
                                )
                            } catch (_: ActivityNotFoundException) {
                                pageError = "Android could not open sharing."
                            }
                        },
                    )
                    Group("Remove") {
                        Press("Uninstall…", {
                            if (!openSettings(context, ownPage(context, Settings.ACTION_APPLICATION_DETAILS_SETTINGS))) {
                                pageError = "Android's page of this app could not be opened."
                            }
                        }, kind = PressKind.DANGER, small = true)
                        Quiet("Opens Android's page of this app.")
                    }
                }
            }
        }
    }

    val client = phone.client
    if (showDevices) {
        FirstDevices(exitState.snapshot?.others.orEmpty(), phone.exit != null, copied, { text ->
            context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("OpsDesk VPN", text))
            copied = text
        }) { showDevices = false }
    }
    if (showExits && client != null) {
        val read = exitState.snapshot != null
        val reached = exitApi != null && !exitState.signedOut
        val waiting = exitState.changing || exitState.reloadingConfig
        var chose by remember { mutableStateOf(false) }
        // Done: the page itself shows the new exit node. What went wrong stays here to be read.
        LaunchedEffect(waiting) {
            if (waiting) chose = true else if (chose && exitState.error == null) showExits = false
        }
        FirstExits(
            rows = ParityLogic.exitRows(ParityLogic.exitOptions(exitState, client), phone.traffic, addresses, read, exitState.changingTo),
            traffic = phone.traffic,
            // What was said about the last change is not true any more once the VPN is off.
            why = ParityLogic.exitLine(exitState.copy(result = null), client, exitApi != null),
            bad = ParityLogic.exitBad(exitState, client, exitApi != null),
            foot = FirstLogic.whenLost(exitState.snapshot, client),
            enabled = reached && exitState.snapshot?.device(client) != null && !waiting,
            onSelect = { if (!it.current && exitController.requestChange(it.node, client, host.vpn)) launchExitChange(it.node) },
            onClose = { showExits = false },
        ) {
            if (read && exitState.snapshot?.exitNodes?.isEmpty() == true) { // nothing to choose from yet: say where that comes from
                Quiet("There is no exit node yet. Whoever runs the server adds Private Internet Access on its web page, with their own account there. Then you choose it here.")
                Press("Add one on the web page", host.web, small = true)
            }
            if (!phone.on) {
                Press("Connect", {
                    showExits = false
                    connectOrDisconnect()
                }, small = true)
            } else if (!waiting && (exitState.error != null || (!read && !exitState.loading))) {
                Press("Try again", readExits, busy = exitState.loading, small = true)
            }
        }
    }

    allowVpn?.let { ask ->
        Ask(
            title = "Turn on the VPN?",
            text = "Android then asks if this app may set up a VPN. Every VPN app gets that question. Choose OK.",
            yes = "Continue",
            onYes = {
                allowVpn = null
                try {
                    vpnPermission.launch(ask)
                } catch (_: ActivityNotFoundException) {
                    pageError = "This phone cannot ask to allow a VPN."
                }
            },
            onClose = { allowVpn = null },
        )
    }

    // Before switching split -> all traffic, or picking an exit node that does not answer.
    exitState.pendingConfirm?.let { confirm ->
        Ask(
            title = confirm.title,
            text = confirm.warning,
            yes = confirm.yes,
            onYes = { launchExitChange(confirm.node) },
            onClose = exitController::dismissConfirm,
        )
    }

    if (showSignOut) {
        Ask(
            title = "Sign out on this phone?",
            text = "The VPN is switched off, and this phone's connection is deleted. To connect again you need the server, your name and your password.",
            yes = "Sign out",
            onYes = {
                showSignOut = false
                host.signOut()
            },
            onClose = { showSignOut = false },
            danger = true,
        )
    }

    if (showAbout) AboutDialog { showAbout = false }
}

@Composable
private fun ProtectionGroup(
    phone: PhoneVpn,
    report: LeakReport?,
    carOutside: Boolean,
    checking: Boolean,
    onOpenVpnSettings: () -> Unit,
    onCheck: () -> Unit,
) = Group("Protection") {
    fun word(on: Boolean?) = when (on) {
        true -> "On"
        false -> "Off"
        null -> "Not known"
    }
    SettingRow(
        "DNS through the VPN",
        "While the VPN is on, this phone looks up names only there.",
        when {
            phone.client == null -> "Not set up"
            phone.held -> "None until the exit node is there"
            phone.dnsServers.isNotEmpty() -> phone.dnsServers.joinToString(", ")
            else -> "None in the settings"
        },
    )
    HorizontalDivider()
    SettingRow("Always-on VPN", "Android starts the VPN by itself and keeps it on.", word(phone.alwaysOn))
    HorizontalDivider()
    SettingRow(
        "Kill switch",
        "Block the internet when the VPN drops. In Android's settings it is called Block connections without VPN.",
        word(phone.lockdown),
    )
    if (phone.alwaysOn == null || phone.lockdown == null) {
        Quiet("Android only tells these two while the VPN is on, from Android 10.")
    }
    Press("Open Android's VPN settings", onOpenVpnSettings, small = true)
    HorizontalDivider()

    val tone = if (checking) Tone.WARN else report?.tone ?: Tone.IDLE
    Column(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }, Arrangement.spacedBy(3.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            if (tone != Tone.IDLE) StatusDot(tone)
            val title = if (checking) "Checking for leaks…" else report?.title ?: "Leaks not checked yet"
            if (tone == Tone.IDLE) Text(title, style = Words.card) else Text(title, color = toneColour(tone), style = Words.card)
        }
        Quiet(
            when {
                checking -> "Reading Android's active DNS servers and routes."
                report != null -> report.line
                else -> "Check for leaks looks at which DNS servers and routes Android uses, and whether IPv6 goes around the VPN."
            },
        )
    }
    if (carOutside) Quiet("Android Auto is outside the VPN, so that it can reach the car. You can change that in the settings of this phone.")
    if (report != null && !checking) {
        Facts(
            "DNS" to Fact(report.dnsValue, report.dnsSub),
            "IPv6" to Fact(report.ipv6Value, report.ipv6Sub),
            "Routes" to Fact(report.routesValue, report.routesSub),
        )
    }
    Press(if (checking) "Checking…" else "Check for leaks", onCheck, busy = checking, small = true)
}

/** What this phone is on the server. */
@Composable
private fun SetupGroup(
    phone: PhoneVpn,
    client: String,
    nowMs: Long,
) = Group("VPN settings of this phone") {
    KeyValue("Device", client)
    KeyValue(
        "Traffic",
        when (phone.traffic) {
            TrafficMode.FULL -> "All traffic"
            TrafficMode.SPLIT -> "Only my other devices"
            TrafficMode.UNKNOWN -> "Not known"
        },
    )
    KeyValue("Last contact", if (phone.lastHandshakeMs > 0L) PhoneLogic.formatAgo(phone.lastHandshakeMs, nowMs) else "Not yet")
    SettingRow("Start with Android", "The VPN comes back by itself after a restart, when it was on.")
}

/** The app's own version, and the button for a new one. */
@Composable
internal fun AppVersion(updater: Updater) = Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp)) {
    val context = LocalContext.current
    val state by updater.ui.collectAsStateWithLifecycle()
    val update = state
    var mayInstall by remember { mutableStateOf(updater.allowed()) }
    var noPage by remember { mutableStateOf(false) }
    LifecycleResumeEffect(updater) {
        mayInstall = updater.allowed()
        onPauseOrDispose {}
    }
    // In the app's own scope: stopped halfway they would stay "Checking…" and "Updating…".
    val onCheckUpdates: () -> Unit = { context.app.scope.launch { updater.check(now = true) } }
    val onInstallUpdate: () -> Unit = { update.release?.let { release -> context.app.scope.launch { updater.install(release) } } }
    val onAllowInstall: () -> Unit = { noPage = !openSettings(context, ownPage(context, Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES)) }
    if (noPage) Notice(Tone.BAD, "Not done", "Android's install permission screen could not be opened.")
    val release = update.release
    Column(Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite }, Arrangement.spacedBy(3.dp)) {
        Text("OpsDesk VPN ${BuildConfig.VERSION_NAME}", style = Words.card)
        Quiet(
            when {
                update.checking -> "Checking for a new version…"
                update.busy -> "Downloading and checking the new version…"
                release != null -> "Version ${release.version} is available."
                !update.said.isNullOrBlank() -> update.said
                else -> "New versions are looked for twice a day."
            },
        )
    }
    update.error?.let { Notice(Tone.BAD, "Not done", it) }
    if (!mayInstall) Quiet("Android asks once: allow OpsDesk VPN to install apps. It only installs its own new versions.")
    Presses { side ->
        if (!mayInstall) {
            Press("Allow installing", onAllowInstall, side, if (release != null) PressKind.MAIN else PressKind.PLAIN, small = true)
        } else if (release != null) {
            Press(
                if (update.busy) "Updating…" else "Install ${release.version}",
                onInstallUpdate,
                side,
                PressKind.MAIN,
                enabled = !update.checking,
                busy = update.busy,
                small = true,
            )
        }
        Press(
            if (update.checking) "Checking…" else "Check for updates",
            onCheckUpdates,
            side,
            enabled = !update.busy,
            busy = update.checking,
            small = true,
        )
    }
}

private fun ownPage(context: Context, action: String) = Intent(action, "package:${context.packageName}".toUri())

/** False when this phone has no such page. */
private fun openSettings(context: Context, page: Intent): Boolean = try {
    context.startActivity(page)
    true
} catch (_: ActivityNotFoundException) {
    false
}

internal fun readWireGuardFile(context: Context, uri: Uri): Result<PendingImport> {
    val name = runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }.getOrNull().orEmpty().ifBlank { "phone.conf" }

    val bytes = try {
        context.contentResolver.openInputStream(uri)?.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
                if (out.size() > MAX_CONF_BYTES) {
                    return Result.failure(IOException("That file is too large to be a WireGuard configuration."))
                }
            }
            out.toByteArray()
        } ?: return Result.failure(IOException("Could not open that file."))
    } catch (_: SecurityException) {
        return Result.failure(IOException("Android did not allow reading that file."))
    } catch (_: IOException) {
        return Result.failure(IOException("Could not read that file."))
    }

    val text = bytes.toString(Charsets.UTF_8)
    return try {
        Vpn.parse(text)
        Result.success(
            PendingImport(
                suggestedName = PhoneLogic.validateImportName(name),
                settings = text,
                summary = PhoneLogic.parseConfigSummary(text),
            ),
        )
    } catch (e: ApiError) {
        Result.failure(e)
    }
}
