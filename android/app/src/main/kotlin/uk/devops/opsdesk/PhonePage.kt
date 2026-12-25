package uk.devops.opsdesk

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.RequiresApi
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
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.time.ZoneId
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** What the page needs from the app. [api] is null while nobody is signed in: the VPN itself still works. */
class PhoneHost(
    val vpn: Vpn, val updater: Updater, val watch: ServerWatch, val api: () -> Api?, val server: () -> Server?,
    val open: (String) -> Unit, val signOut: () -> Unit, val changeServer: () -> Unit, val forget: () -> Unit,
    val unlock: UnlockHost, val vpnFile: VpnFileHost,
)

/** The VPN file that was picked. It waits in the window until this page is there to read it, also behind the lock. */
class VpnFileHost(val picked: () -> Uri?, val taken: () -> Unit, val pick: () -> Unit)

private const val MAX_CONF_BYTES = 64 * 1024
private const val LOOK_INTERVAL_MS = 2_000L
private const val CLOCK_INTERVAL_MS = 5_000L
private const val EXITS_INTERVAL_MS = 30_000L
private const val MAX_ADDRESSES = 10
private const val NOT_ALLOWED =
    "Android did not allow the VPN. Tap the round button again and choose OK. If Android asks nothing, another VPN app is set as Always-on VPN."

/** The first page of the app ("vpn") with the VPN of this phone, and the settings of this phone ("pc"). */
@Composable
fun PhonePage(host: PhoneHost, section: String, onSection: (String) -> Unit, modifier: Modifier = Modifier) {
    var details by remember(section) { mutableStateOf(false) } // the rest about the VPN, behind the first page
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current

    val prefs = remember(context) { PhonePrefs(context) }
    val notes = remember(context) { Notes(context) }
    val exitController = context.app.exits

    val phone by host.vpn.phone.collectAsStateWithLifecycle()
    val update by host.updater.ui.collectAsStateWithLifecycle()
    val exitState by exitController.ui.collectAsStateWithLifecycle()

    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var mayInstall by remember { mutableStateOf(host.updater.allowed()) }
    var hasFinger by remember { mutableStateOf(UnlockPhone.hasFinger(context)) }
    val lockOn by host.unlock.on.collectAsStateWithLifecycle()
    var hasNotifPermission by remember { mutableStateOf(notes.hasPermission()) }

    val seen by host.watch.ui.collectAsStateWithLifecycle()
    var showExits by remember(section) { mutableStateOf(false) }
    var carOutside by remember { mutableStateOf(host.vpn.wantsCarOutside()) }
    var showForget by remember { mutableStateOf(false) }
    var showSetup by remember { mutableStateOf(false) }
    var showRemove by remember { mutableStateOf(false) }
    var showSignOut by remember { mutableStateOf(false) }
    var showAbout by remember { mutableStateOf(false) }
    var pendingImport by remember { mutableStateOf<PendingImport?>(null) }
    var pageMessage by remember { mutableStateOf<String?>(null) }
    var pageError by remember { mutableStateOf<String?>(null) }
    var accountUser by remember(host.server()?.address) { mutableStateOf<String?>(null) }

    // A report counts only for the connection it was made of.
    var leakReport by remember(phone.on, phone.client, phone.connectedSinceMs) { mutableStateOf<LeakReport?>(null) }
    var checkingLeaks by remember { mutableStateOf(false) }

    val api = host.api()
    val server = host.server()

    LaunchedEffect(api, server?.address, server?.pin, seen.reachable) {
        val current = api
        accountUser = if (current != null && server != null) {
            withContext(Dispatchers.IO) { AccountLogic.user(server.address, server.pin, current.cookie) }
        } else null
    }

    /** Public addresses of the exit nodes of this server, as far as it knows them. */
    var addresses by remember(host.server()?.address) { mutableStateOf(emptyMap<String, String>()) }

    /** What the last reading of the exit nodes said, to tell it from what went wrong with a change. */
    var unread by remember { mutableStateOf(exitController.ui.value.error) }

    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) host.vpn.switch(true) else pageError = NOT_ALLOWED
    }

    val notifPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        hasNotifPermission = granted && notes.hasPermission()
    }

    val vpnFile = host.vpnFile.picked()
    LaunchedEffect(vpnFile) {
        if (vpnFile == null) return@LaunchedEffect
        pageError = null
        val loaded = withContext(Dispatchers.IO) { readWireGuardFile(context, vpnFile) }
        loaded.onSuccess { pendingImport = it }
        loaded.onFailure {
            pageError = it.message ?: "Could not read that file."
            host.vpnFile.taken()
        }
    }

    // In the app's own scope: leaving the page must not stop it halfway.
    val readExits: () -> Unit = {
        context.app.scope.launch {
            exitController.load(host.api(), host.vpn.phone.value.client, host.vpn, allowAutoReload = true)
            unread = exitController.ui.value.error
        }
    }

    // Away from home the server is only there once the VPN is. After that a node can go or come back at any time.
    LaunchedEffect(phone.client, api, phone.on, phone.answered) {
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
    LaunchedEffect(api, nodes) {
        if (api == null) return@LaunchedEffect
        for (node in nodes.take(MAX_ADDRESSES)) {
            if (node in addresses) continue
            val found = withContext(Dispatchers.IO) { ParityExit.address(api, node) }
            if (found.isNotEmpty()) addresses = addresses + (node to found)
        }
    }

    // What Android's own settings may have changed meanwhile.
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                mayInstall = host.updater.allowed()
                hasFinger = UnlockPhone.hasFinger(context)
                hasNotifPermission = notes.hasPermission()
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

    val connectOrDisconnect: () -> Unit = {
        pageError = null
        pageMessage = null
        if (phone.on) {
            host.vpn.switch(false)
        } else {
            val ask = VpnService.prepare(context)
            if (ask == null) {
                host.vpn.switch(true)
            } else {
                try {
                    vpnPermission.launch(ask)
                } catch (_: ActivityNotFoundException) {
                    pageError = "This phone cannot ask to allow a VPN."
                }
            }
        }
    }

    val launchExitChange: (String) -> Unit = { target ->
        val currentApi = host.api()
        val client = phone.client
        if (currentApi != null && client != null) {
            context.app.scope.launch { exitController.choose(target, currentApi, client, host.vpn) }
        } else {
            exitController.dismissConfirm()
        }
    }

    val signIn: () -> Unit = { if (host.server() == null) host.changeServer() else host.open("#/") }

    val pickFile: () -> Unit = {
        try {
            host.vpnFile.pick()
        } catch (_: ActivityNotFoundException) {
            pageError = "There is no app on this phone to choose a file with."
        }
    }

    BoxWithConstraints(modifier.fillMaxSize().imePadding().semantics { paneTitle = if (section == "pc") "This phone" else "VPN" }, contentAlignment = Alignment.TopCenter) {
        val wide = maxWidth > 600.dp
        BackHandler(details) { details = false }
        key(section == "pc", details) { // each page has its own place to scroll to
            Column(
                Modifier
                    .widthIn(max = 760.dp)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = if (wide) 24.dp else if (section == "pc") 12.dp else 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (section == "pc") {
                    Text("This phone", Modifier.semantics { heading() }, style = Words.page)
                } else if (details) {
                    BackRow("VPN") { details = false }
                    Text("Protection and settings", Modifier.semantics { heading() }, style = Words.page)
                } else {
                    FirstTop { onSection("pc") }
                    phone.client.let { client ->
                        val (exit, lost) = if (client == null) null to false else ParityLogic.exitNow(exitState, client)
                        FirstButton(FirstLogic.words(phone, nowMs, exitState.reloadingConfig), phone.on) {
                            if (client != null) connectOrDisconnect() else if (api != null) showSetup = true else signIn()
                        }
                        if (client == null) {
                            Press("Set up from your server", { if (api != null) showSetup = true else signIn() }, Modifier.fillMaxWidth(), PressKind.MAIN)
                            Press("Import a WireGuard file", pickFile, Modifier.fillMaxWidth())
                        } else {
                            Column(Modifier.fillMaxWidth().padding(top = 8.dp)) {
                                FirstRow(
                                    if (phone.on) "Going out through" else "Will go out through",
                                    FirstLogic.goingOut(exit, phone.traffic) + if (lost) ", not answering" else "",
                                    lost,
                                ) { showExits = true }
                                if (phone.on) FirstRow("Speed", FirstLogic.speedText(phone.rxSpeed, phone.txSpeed))
                                FirstRow("Websites see", FirstLogic.seen(phone, exit, addresses, remember(client) { host.vpn.serverAddress() }))
                                FirstRow("Protection and settings", "") { details = true }
                                val open = if (api == null) 0 else seen.status?.alerts.orEmpty().size
                                if (open > 0) FirstAttention(open) { host.open("#/") }
                                HorizontalDivider()
                            }
                        }
                    }
                }

                pageError?.let { Notice(Tone.BAD, "Not done", it) }
                pageMessage?.let { Notice(Tone.OK, "Done", it) }
                if (api == null) {
                    if (phone.client != null) {
                        Notice(
                            null,
                            "Not connected to OpsDesk",
                            "The VPN of this phone keeps working with its last settings.",
                            "Connect to OpsDesk",
                            signIn,
                        )
                    }
                } else if (seen.status != null && !seen.reachable) {
                    Notice(
                        Tone.WARN,
                        "OpsDesk server not reachable",
                        "The VPN keeps its last settings. Check the internet connection or the server address.",
                    )
                }
                if (ParityLogic.muted(seen.mutedUntilMs, nowMs)) {
                    Notice(
                        null,
                        "Notifications muted",
                        "Alert notifications stay quiet until ${ParityLogic.clock(seen.mutedUntilMs, ZoneId.systemDefault())}.",
                        "Unmute",
                        host.watch::unmute,
                    )
                }

                if (section != "pc" && details) {
                    if (phone.client != null) {
                        val (exit, lost) = ParityLogic.exitNow(exitState, phone.client.orEmpty())
                        ParityFacts(phone, exit, lost)
                    }
                    ProtectionGroup(
                        phone = phone,
                        report = leakReport,
                        carOutside = phone.on && host.vpn.carIsOutside(),
                        checking = checkingLeaks,
                        last = phone.client == null,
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
                        SetupGroup(phone, client, nowMs, { showSetup = true }, pickFile, { showRemove = true })
                    }
                } else if (section == "pc") {
                    val noPasskey = server?.let { PasskeyRules.why(it.address, it.pin, Build.VERSION.SDK_INT) }
                    val hasPasskey = PasskeyStore(context).of(server?.address) != null
                    val mayAdd = server != null && noPasskey == null && !hasPasskey && hasFinger && api != null
                    val openFinger: () -> Unit = {
                        if (!openFingerprintSettings(context)) {
                            pageError = "Android's fingerprint settings could not be opened on this phone."
                        }
                    }
                    val passkeyNote = when {
                        server == null -> "Connect to OpsDesk first."
                        noPasskey != null -> noPasskey
                        hasPasskey -> "This phone has one. It stays on this phone and is not copied to your Google account."
                        !hasFinger -> "Set up a fingerprint or a strong face unlock in Android's settings first."
                        api == null -> "This phone has none. Sign in to add one."
                        else -> "This phone has none. With one you sign in without password and code."
                    }
                    val passkeyHelp: Pair<String, () -> Unit>? = when {
                        mayAdd -> "Add a passkey" to host.unlock.addPasskey
                        server == null -> "Connect to OpsDesk" to host.changeServer
                        noPasskey != null -> if (
                            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                            (PasskeyRules.host(server.address) == null || server.pin != null)
                        ) {
                            "Change server" to host.changeServer
                        } else {
                            null
                        }
                        hasPasskey -> null
                        !hasFinger -> "Open fingerprint settings" to openFinger
                        api == null -> "Sign in" to signIn
                        else -> null
                    }
                    AccountGroup(
                        address = server?.address,
                        signedIn = api != null,
                        user = accountUser,
                        passkey = passkeyNote,
                        passkeyButton = passkeyHelp?.first,
                        onPasskey = passkeyHelp?.second,
                        onChangeServer = host.changeServer,
                        onSignOut = { showSignOut = true },
                    )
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
                    ParityOptions(
                        state = seen,
                        nowMs = nowMs,
                        watch = host.watch,
                        onAllowNotes = if (hasNotifPermission) {
                            null
                        } else {
                            {
                                // Android shows its question only a few times; after that there are only its settings.
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !prefs.notificationPermissionAsked) {
                                    prefs.notificationPermissionAsked = true
                                    notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                                } else if (!openSettings(context, notificationSettings(context))) {
                                    pageError = "Android's notification settings could not be opened."
                                }
                            }
                        },
                    )
                    AppGroup(
                        update = update,
                        mayInstall = mayInstall,
                        autoUpdate = seen.autoUpdate,
                        onAutoUpdate = host.watch::installAlone,
                        // In the app's own scope: stopped halfway they would stay "Checking…" and "Updating…".
                        onCheckUpdates = { context.app.scope.launch { host.updater.check(now = true) } },
                        onInstallUpdate = { update.release?.let { release -> context.app.scope.launch { host.updater.install(release) } } },
                        onAllowInstall = {
                            if (!openSettings(context, ownPage(context, Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))) {
                                pageError = "Android's install permission screen could not be opened."
                            }
                        },
                        onAbout = { showAbout = true },
                    )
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
                        notificationsGranted = hasNotifPermission,
                    )
                    PhoneMoreCard(
                        onCopy = {
                            val clipboard = context.getSystemService(ClipboardManager::class.java)
                            clipboard?.setPrimaryClip(ClipData.newPlainText("OpsDesk VPN diagnostics", diagnostics))
                            pageMessage = "Diagnostics copied."
                            pageError = null
                        },
                        onShare = {
                            try {
                                context.startActivity(
                                    Intent.createChooser(
                                        Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, diagnostics),
                                        "Share OpsDesk diagnostics",
                                    ),
                                )
                            } catch (_: ActivityNotFoundException) {
                                pageError = "Android could not open sharing."
                            }
                        },
                    )
                    ParityServer(server?.address, server?.pin, seen, phone.client, host.open)
                    ParityDevices(seen, phone.client, host.open)
                    ParityAlerts(seen, nowMs, host.open)
                    RemoveGroup(
                        onForget = { showForget = true },
                        onUninstall = {
                            if (!openSettings(context, ownPage(context, Settings.ACTION_APPLICATION_DETAILS_SETTINGS))) {
                                pageError = "Android's page of this app could not be opened."
                            }
                        },
                    )
                }
            }
        }
    }

    val client = phone.client
    if (showExits && client != null) {
        val read = exitState.snapshot != null
        val signedIn = api != null && !exitState.signedOut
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
            why = ParityLogic.exitLine(exitState.copy(result = null), client, api != null),
            bad = ParityLogic.exitBad(exitState, client, api != null),
            foot = FirstLogic.whenLost(exitState.snapshot, client),
            enabled = signedIn && exitState.snapshot?.device(client) != null && !waiting,
            onSelect = { if (!it.current && exitController.requestChange(it.node, client, host.vpn)) launchExitChange(it.node) },
            onClose = { showExits = false },
        ) {
            if (!signedIn) {
                Press("Sign in", signIn, small = true)
            } else if (!waiting && (exitState.error != null || (!read && !exitState.loading))) {
                Press("Try again", readExits, busy = exitState.loading, small = true)
            }
        }
    }

    // Before switching split -> all traffic, or picking an exit node that does not answer.
    exitState.pendingConfirm?.let { confirm ->
        Ask(
            title = "Switch to ${confirm.label}?",
            text = confirm.warning,
            yes = "Choose ${confirm.label}",
            onYes = { launchExitChange(confirm.node) },
            onClose = exitController::dismissConfirm,
        )
    }

    if (showSetup) {
        PhoneSetupDialog(
            api = api,
            vpn = host.vpn,
            currentClient = phone.client,
            onPickFile = {
                showSetup = false
                pickFile()
            },
            onDone = { message ->
                showSetup = false
                pageMessage = if (host.vpn.phone.value.on) message else "$message Tap the round button to connect."
                pageError = null
                details = false
            },
            onClose = { showSetup = false },
        )
    }

    pendingImport?.let { imp ->
        ImportConfirmDialog(
            pending = imp,
            replacing = phone.client,
            onConfirm = { chosenName ->
                pendingImport = null
                host.vpnFile.taken()
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) { host.vpn.setUp(chosenName, imp.settings) }
                        pageMessage = "Imported $chosenName on this phone. Tap the round button to connect."
                        pageError = null
                        details = false
                    } catch (e: ApiError) {
                        pageError = e.message ?: "The VPN file could not be used."
                    }
                }
            },
            onClose = {
                pendingImport = null
                host.vpnFile.taken()
            },
        )
    }

    if (showRemove && phone.client != null) {
        Ask(
            title = "Remove the VPN from this phone?",
            text = "The device ${phone.client} stays on the server, so you can set it up here again.",
            yes = "Remove",
            onYes = {
                showRemove = false
                host.vpn.forget()
                details = false
                pageMessage = "Removed the VPN from this phone."
            },
            onClose = { showRemove = false },
            danger = true,
        )
    }

    if (showSignOut) {
        Ask(
            title = "Sign out?",
            text = "You need your password to sign in again. This phone's VPN stays as it is.",
            yes = "Sign out",
            onYes = {
                showSignOut = false
                host.signOut()
            },
            onClose = { showSignOut = false },
        )
    }

    if (showForget) ParityForgetDialog(host.forget) { showForget = false }
    if (showAbout) AboutDialog { showAbout = false }
}

@Composable
private fun ProtectionGroup(
    phone: PhoneVpn,
    report: LeakReport?,
    carOutside: Boolean,
    checking: Boolean,
    last: Boolean,
    onOpenVpnSettings: () -> Unit,
    onCheck: () -> Unit,
) = Group("Protection", last = last) {
    fun word(on: Boolean?) = when (on) {
        true -> "On"
        false -> "Off"
        null -> "Not known"
    }
    SettingRow(
        "DNS through the VPN",
        "While the VPN is on, this phone looks up names at this server.",
        when {
            phone.client == null -> "Not set up"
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

/** What this phone is on the server, and other settings for it. */
@Composable
private fun SetupGroup(
    phone: PhoneVpn,
    client: String,
    nowMs: Long,
    onSetUp: () -> Unit,
    onImport: () -> Unit,
    onRemove: () -> Unit,
) = Group("VPN settings of this phone", last = true) {
    KeyValue("Device", client)
    KeyValue(
        "Traffic",
        when (phone.traffic) {
            TrafficMode.FULL -> "All traffic"
            TrafficMode.SPLIT -> "Only the home network"
            TrafficMode.UNKNOWN -> "Not known"
        },
    )
    KeyValue("Last contact", if (phone.lastHandshakeMs > 0L) PhoneLogic.formatAgo(phone.lastHandshakeMs, nowMs) else "Not yet")
    SettingRow("Start with Android", "The VPN comes back by itself after a restart, when it was on.")
    Presses { side ->
        Press("Set up again", onSetUp, side, small = true)
        Press("Import a file", onImport, side, small = true)
    }
    Press("Remove from this phone…", onRemove, kind = PressKind.DANGER, small = true)
}

@Composable
private fun AppGroup(
    update: UpdateState,
    mayInstall: Boolean,
    autoUpdate: Boolean,
    onAutoUpdate: (Boolean) -> Unit,
    onCheckUpdates: () -> Unit,
    onInstallUpdate: () -> Unit,
    onAllowInstall: () -> Unit,
    onAbout: () -> Unit,
) = Group("This app", quiet = true) {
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
    SwitchRow(
        "Install updates by itself",
        "Install new versions of the app when it is not on the screen.",
        autoUpdate,
        onAutoUpdate,
    )
    Press("About this app", onAbout, kind = PressKind.LINK)
}

@Composable
private fun RemoveGroup(onForget: () -> Unit, onUninstall: () -> Unit) =
    Group("Remove", quiet = true, last = true) { ParityRemove(onForget, onUninstall) }

private fun ownPage(context: Context, action: String) = Intent(action, "package:${context.packageName}".toUri())

private fun notificationSettings(context: Context) =
    Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)

/** False when this phone has no such page. */
private fun openSettings(context: Context, page: Intent): Boolean = try {
    context.startActivity(page)
    true
} catch (_: ActivityNotFoundException) {
    false
}

@RequiresApi(Build.VERSION_CODES.R)
private fun openBiometricEnroll(context: Context): Boolean = openSettings(
    context,
    Intent(Settings.ACTION_BIOMETRIC_ENROLL).putExtra(
        Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED,
        BiometricManager.Authenticators.BIOMETRIC_STRONG,
    ),
)

/** Android's fingerprint or face settings; false when this phone has neither page. */
private fun openFingerprintSettings(context: Context): Boolean {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        if (openBiometricEnroll(context)) return true
    }
    return openSettings(context, Intent(Settings.ACTION_SECURITY_SETTINGS))
}

private fun readWireGuardFile(context: Context, uri: Uri): Result<PendingImport> {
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
