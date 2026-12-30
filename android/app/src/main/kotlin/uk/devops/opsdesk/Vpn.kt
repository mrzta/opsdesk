package uk.devops.opsdesk

import android.app.AppOpsManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.Process
import android.os.SystemClock
import android.service.quicksettings.TileService
import com.wireguard.android.backend.BackendException
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.BadConfigException
import com.wireguard.config.Config
import java.io.IOException
import java.net.InetAddress
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.distinctUntilChangedBy
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

data class PhoneVpn(
    /** The device this phone is on the server; null until it is set up. */
    val client: String? = null,
    val on: Boolean = false,
    val busy: Boolean = false,
    /** The server has answered: WireGuard itself is silent about a server that isn't there. */
    val answered: Boolean = false,
    val error: String? = null,
    val lastHandshakeMs: Long = 0L,
    val connectedSinceMs: Long = 0L,
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    /** Bytes a second since the look before; null until there are two. */
    val rxSpeed: Long? = null,
    val txSpeed: Long? = null,
    val traffic: TrafficMode = TrafficMode.UNKNOWN,
    val dnsServers: List<String> = emptyList(),
    /** The exit node this phone connects to by itself, "" while it is not known where the internet goes; null: through the server. */
    val exit: String? = null,
    /** There is no connection to it yet, so nothing goes out. */
    val held: Boolean = false,
    /** The server took what was sent, and nothing came back. */
    val silent: Boolean = false,
    /** Why not, after a try. */
    val trouble: String = "",
    /** New settings have not worked for half a minute: what the person can do. Nothing goes past the VPN until they say so. */
    val late: String = "",
    /** Read from Android's running VpnService (API 29+); null when it can't be known right now. */
    val alwaysOn: Boolean? = null,
    val lockdown: Boolean? = null,
    /** What [lockdown] was the last time that Android told it, also while the VPN is off. */
    val blocks: Boolean? = null,
) {
    /** Nothing goes out: the exit node is not there yet, does not answer or is not even known. */
    val onHold: Boolean get() = on && !busy && !answered && exit != null
}

/** This phone's own WireGuard connection. It works without a sign-in: away from home it comes first. */
class Vpn(private val context: Context, private val store: SessionStore, private val scope: CoroutineScope) : ExitLink {
    private val prefs = PhonePrefs(context)
    private val state = MutableStateFlow(initialState())
    override val phone = state.asStateFlow()

    init {
        // Only when the widget would look different: the byte counts change every two seconds and are not on it.
        scope.launch {
            state.drop(1)
                .distinctUntilChangedBy { WidgetLogic.describe(it, null, false, System.currentTimeMillis()) }
                .collect { WidgetVpnProvider.updateAll(context) }
        }
        scope.launch(Dispatchers.IO) { state.distinctUntilChangedBy(ShortcutLogic::vpnLabel).collect { Shortcuts.update(context) } }
        // The widget also shows the exit node, wherever that was changed.
        scope.launch {
            context.app.exits.ui.map { it.lastKnownExit }.distinctUntilChanged().drop(1).collect { WidgetVpnProvider.updateAll(context) }
        }
    }

    init {
        // Also when no page of the app is open and the screen is off.
        scope.launch(Dispatchers.IO) {
            state.map { it.on }.distinctUntilChanged().collectLatest { on ->
                if (!on) return@collectLatest
                tend(
                    waited = { System.currentTimeMillis() - state.value.connectedSinceMs },
                    soon = { state.value.onHold || !store.vpnWorked },
                    look = ::look,
                    ask = { scope.launch { tendExit() } }, // on its own: making the connection again ends this loop
                    late = { if (!store.vpnWorked) scope.launch { late() } },
                )
            }
        }
        // An update that had to wait for the VPN.
        scope.launch {
            state.map { it.on }.distinctUntilChanged().drop(1).collect { on -> if (!on) UpdateJob.soonIfWaiting(context) }
        }
    }

    private val tending = Mutex()

    private suspend fun tendExit() {
        if (!tending.tryLock()) return // the last one still waits for the server
        try {
            context.app.exits.load(DeviceApi.of(this, store.address), state.value.client, this, allowAutoReload = false)
        } finally {
            tending.unlock()
        }
    }

    private fun firewall() = "Usually its firewall is still closed: let UDP port ${DirectExit.port(store.vpnSettings.orEmpty())} in, on your hosting " +
        "company's website, under Firewall."

    /**
     * The first try with new settings gets no answer. A VPN that was on before is back by itself, when nothing opens with that. Otherwise only the person
     * switches it off: whoever keeps a phone from its server, on some Wi-Fi, must not get its traffic that way.
     */
    private suspend fun late() {
        if (store.wasOnBefore) goBack(byItself = true)
        state.update { if (!it.on || it.answered || store.vpnWorked) it else it.copy(late = ParityLogic.late(it.traffic, firewall())) }
    }

    /** Whether there is a VPN from before the new settings, which have not worked yet. */
    fun hasBefore() = !store.vpnWorked && store.hasBefore

    /**
     * The VPN from before the new settings, as it was: on or off. [byItself] only when it starts at once: a name that nobody answers for would leave the
     * phone without any VPN meanwhile, and for good after that.
     */
    suspend fun goBack(byItself: Boolean = false) = changes.withLock {
        if (store.vpnWorked || !store.hasBefore) return@withLock
        val fixed = store.beforeFixed
        fun read(settings: String?) = try {
            settings?.let { ready(it, store.beforeExit) }
        } catch (_: ApiError) {
            null
        }
        val before = read(fixed) ?: if (byItself) return@withLock else read(store.before)
        if (before == null) {
            state.update { it.copy(error = "The VPN from before could not be read. Scan the code of your invitation again.") }
            return@withLock
        }
        val said = if (state.value.on) "The new server did not answer, so this phone's VPN from before is back. ${firewall()}" else
            "The new VPN could not start, so this phone's VPN from before is back. To try again, ask for a new invitation."
        if (store.wasOnBefore) {
            try {
                why = "the server did not answer the first time"
                up(before) // WireGuard ends the new one for it, and takes that up again when this one does not start
            } catch (e: Exception) {
                log.error("vpn", "The VPN from before could not be started: ${reason(e)}. " + if (state.value.on) "The new one goes on." else "The VPN is off.")
                store.onlyByHand()
                state.update { it.copy(error = backendError(e)) }
                RestoreJob.ifNeeded(context)
                return@withLock
            }
        } else if (state.value.on) {
            down("the server did not answer the first time")
        }
        store.vpnBack()
        state.update {
            it.copy(client = store.vpnClient, error = said).using(store.vpnSettings.orEmpty(), store.directExit)
        }
    }

    /** The VPN that works now, ready to come back without looking up a name; null when that is not known. */
    private suspend fun asItWorks(): String? {
        if (!state.value.answered) return null
        val settings = store.vpnSettings ?: return null
        val found = scope.async(Dispatchers.IO) { PhoneLogic.fixed(settings, ::addresses) }
        return withTimeoutOrNull(NAME_MS) { found.await() }
    }

    private fun addresses(name: String): List<String> = try {
        InetAddress.getAllByName(name).mapNotNull { it.hostAddress }
    } catch (_: IOException) {
        emptyList()
    }

    private val backend by lazy { GoBackend(context) }
    private val changes = Mutex()

    @Volatile private var lookedAt = 0L
    private val flow = Flow()

    private val log get() = context.app.log

    /** Why the app itself stops the tunnel now, for the log. */
    @Volatile private var why = ""

    /** This app itself is starting or stopping the tunnel. */
    @Volatile private var ours = false

    private val tunnel = object : Tunnel {
        override fun getName() = "opsdesk"

        // Also called when Android ends the connection, for example because another VPN app took over.
        override fun onStateChange(newState: Tunnel.State) {
            val isUp = newState == Tunnel.State.UP
            // Switched off in Android, or another VPN app was chosen: a restart must not take the connection back.
            if (!isUp && !ours) store.vpnWanted = false
            when {
                isUp -> log.info("vpn", "VPN on")
                ours -> log.info("vpn", "VPN off: $why")
                else -> log.warn("vpn", "VPN off: Android ended it, or another VPN app took over")
            }
            val now = System.currentTimeMillis()
            val since = if (isUp) {
                now.also { prefs.connectedSinceMs = it }
            } else {
                prefs.connectedSinceMs = 0L
                0L
            }
            val flags = if (isUp) readSystemFlags() else (null to null)
            lookedAt = 0L
            state.update {
                it.copy(
                    on = isUp,
                    answered = false,
                    silent = false,
                    // Those of the last connection would say "no answer" about a new one that is still starting.
                    lastHandshakeMs = if (isUp) 0L else it.lastHandshakeMs,
                    rxBytes = if (isUp) 0L else it.rxBytes,
                    txBytes = if (isUp) 0L else it.txBytes,
                    rxSpeed = null,
                    txSpeed = null,
                    connectedSinceMs = since,
                    alwaysOn = flags.first,
                    lockdown = flags.second,
                    blocks = blocks(flags.second),
                    late = "",
                )
            }
            if (isUp) WidgetVpnProvider.scheduleStatusLooks(context) else WidgetVpnProvider.cancelStatusLooks(context)
            TileService.requestListeningState(context, ComponentName(context, VpnTile::class.java))
        }
    }

    private fun initialState(): PhoneVpn {
        val settings = store.vpnSettings
        val phone = PhoneVpn(
            client = store.vpnClient.takeIf { settings != null }, // settings that can't be read are no VPN
            connectedSinceMs = prefs.connectedSinceMs,
            blocks = prefs.blocks,
        )
        return if (settings == null) phone else phone.using(settings, store.directExit)
    }

    /** Where the internet goes with these settings, and who is asked for names. */
    private fun PhoneVpn.using(settings: String, exit: DirectExit?): PhoneVpn {
        val used = used(settings, exit)
        val summary = PhoneLogic.parseConfigSummary(used)
        val goes = exit.takeIf { used != settings }
        return copy(
            traffic = summary.traffic, dnsServers = if (goes?.held == true) emptyList() else summary.dnsServers,
            exit = goes?.name, held = goes?.held == true, trouble = "", late = "",
        )
    }

    /**
     * Whether Android still has to ask the user to allow a VPN from this app. This only looks. VpnService.prepare
     * does more: once this app was allowed, it ends the connection of any other VPN app.
     */
    fun needsPermission(): Boolean {
        val ops = context.getSystemService(AppOpsManager::class.java)
        return try {
            @Suppress("DEPRECATION") // the newer name needs Android 10
            ops.checkOpNoThrow(ALLOWED_VPN, Process.myUid(), context.packageName) != AppOpsManager.MODE_ALLOWED
        } catch (_: IllegalArgumentException) { // not known on this phone: starting the tunnel finds out
            false
        }
    }

    private inline fun <T> byUs(block: () -> T): T {
        ours = true
        try {
            return block()
        } finally {
            ours = false
        }
    }

    private fun down(because: String) = byUs {
        why = because
        backend.setState(tunnel, Tunnel.State.DOWN, null)
    }

    private suspend fun up(config: Config) = byUs {
        try {
            backend.setState(tunnel, Tunnel.State.UP, config)
        } catch (_: IllegalStateException) {
            // Android lets no app start a service from the background: the widget, or after a restart. Binding is allowed.
            bound { backend.setState(tunnel, Tunnel.State.UP, config) }
        }
    }

    /** Runs [block] while WireGuard's service is there because this app is bound to it. */
    private suspend fun bound(block: () -> Tunnel.State): Tunnel.State {
        val there = CompletableDeferred<Unit>()
        val link = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, service: IBinder) {
                there.complete(Unit)
            }

            override fun onServiceDisconnected(name: ComponentName) = Unit
        }
        // The action makes the service answer, so that it is known to be there.
        context.bindService(Intent(VpnService.SERVICE_INTERFACE).setClassName(context, SERVICE), link, Context.BIND_AUTO_CREATE)
        try {
            withTimeoutOrNull(BIND_MS) { there.await() }
            return block().also { keep() }
        } finally {
            context.unbindService(link)
        }
    }

    /** Started as well, as WireGuard itself does it: then Android brings the service back when it ended this app. */
    private fun keep() {
        try {
            context.startService(Intent().setClassName(context, SERVICE))
        } catch (_: IllegalStateException) {
            // Still in the background: the connection works without it.
        }
    }

    /** The settings of the server, or with an exit node that this phone connects to by itself in front. */
    private fun used(settings: String, exit: DirectExit? = store.directExit): String = exit?.into(settings) ?: PhoneLogic.withIpv6(settings)

    /** What WireGuard gets, with Android Auto outside the VPN when that is chosen. */
    private fun ready(settings: String, exit: DirectExit? = store.directExit): Config {
        val all = used(settings, exit)
        return parse(if (prefs.carOutside && CarRule.installed(context)) CarRule.outside(all) else all)
    }

    override fun straight(): DirectExit? = store.directExit

    override fun straightLost(): Boolean {
        val now = state.value
        val exit = store.directExit ?: return false
        if (exit.held) return exit.name.isNotEmpty()
        return now.on && !now.busy && !now.answered && System.currentTimeMillis() - now.connectedSinceMs > STRAIGHT_MS
    }

    override fun trouble(why: String) = state.update { if (it.exit == null) it else it.copy(trouble = why) }

    override suspend fun goStraight(exit: DirectExit?): String? {
        val client = state.value.client ?: return "The VPN is not set up on this phone."
        val settings = store.vpnSettings ?: return "The VPN is not set up on this phone."
        // The same one, only made known there again, or both hold everything back: starting over would let traffic out for a moment.
        if (used(settings, exit) == used(settings)) {
            store.directExit = exit
            state.update { it.using(settings, exit) }
            return null
        }
        return replace(client, settings, exit)
    }

    /** Whether Android Auto is on this phone and goes around its VPN. */
    fun carIsOutside(): Boolean =
        prefs.carOutside && CarRule.installed(context) && store.vpnSettings?.let(CarRule::applies) == true

    fun wantsCarOutside(): Boolean = prefs.carOutside

    /** The server's public address, or "" when the settings only have a name for it. */
    fun serverAddress(): String = store.vpnSettings.orEmpty().lineSequence()
        .map { it.substringBefore('#') }.firstOrNull { it.substringBefore('=').trim().equals("Endpoint", ignoreCase = true) }
        ?.substringAfter('=')?.trim()?.let(ParityLogic::publicAddress).orEmpty()

    /** Whether this phone's VPN is of the server whose page is at [address]. It can look up names. */
    fun isOf(address: String): Boolean {
        val settings = store.vpnSettings ?: return false
        return PhoneLogic.sameServer(settings, address, ::addresses)
    }

    /** Null when done, or why the VPN could not start again with it. */
    suspend fun putCarOutside(on: Boolean): String? {
        prefs.carOutside = on
        val client = state.value.client ?: return null
        val settings = store.vpnSettings
        return if (state.value.on && settings != null) replaceSettings(client, settings) else null
    }

    fun listenForAlwaysOn() = GoBackend.setAlwaysOnCallback { switch(true) }

    /** Takes over the settings of [client], which [server] gave to [person]; refuses what WireGuard can't read. */
    suspend fun setUp(client: String, settings: String, server: Server? = null, person: String? = null) {
        parse(settings)
        val asked = DirectExit("") // the server says where the internet goes, before any of it goes out
        changes.withLock {
            val fixed = asItWorks()
            if (state.value.on) down("set up again")
            store.saveOther(client, settings, server, person, fixed)
            store.directExit = asked
            store.vpnWorked = false
            prefs.connectedSinceMs = 0L
            prefs.clearExit(client)
            state.value = PhoneVpn(client = client, blocks = prefs.blocks).using(settings, asked)
        }
        context.app.exits.clearMessage() // what went wrong as another device; the list is read again only without it
        WidgetVpnProvider.updateAll(context) // set up as the same device again nothing above changes, only its exit
    }

    /**
     * Replaces saved VPN settings while keeping the on/off state and the wish to be connected.
     * If reconnecting with the new settings fails, the previous settings are kept working.
     * Returns null on success, or a plain error message.
     */
    override suspend fun replaceSettings(client: String, settings: String): String? = replace(client, settings, store.directExit)

    private suspend fun replace(client: String, settings: String, exit: DirectExit?): String? = withContext(Dispatchers.IO) {
        // Never on the main thread: WireGuard looks up names, and waits for a service that starts there.
        val newConfig = try {
            ready(settings, exit)
        } catch (e: ApiError) {
            return@withContext e.message
        }
        changes.withLock {
            val oldSettings = store.vpnSettings
            val oldExit = store.directExit
            // The VPN was removed from this phone, or set up as another device, while these were on their way.
            if (!ParityExit.sameDevice(oldSettings, settings)) return@withContext ParityExit.otherDevice(client)
            val oldConfig = oldSettings?.let {
                try {
                    ready(it)
                } catch (_: ApiError) {
                    null
                }
            }
            val wasOn = state.value.on
            val wasWanted = store.vpnWanted

            if (wasOn) {
                state.update { it.copy(busy = true, error = null) }
                try {
                    if (exit != null) store.directExit = exit // first: if Android ends the app now, nothing opens by itself
                    down("starts again with new settings")
                    up(newConfig)
                    store.saveVpn(client, settings)
                    store.directExit = exit
                    store.vpnWanted = wasWanted
                    state.update { it.copy(client = client, busy = false, error = null).using(settings, exit) }
                    null
                } catch (e: Exception) {
                    store.directExit = oldExit
                    // Keep the old settings active and try to restore the previous tunnel.
                    val back = oldConfig != null && try {
                        up(oldConfig)
                        true
                    } catch (_: Exception) {
                        false
                    }
                    store.vpnWanted = wasWanted
                    val why = backendError(e)
                    log.error("vpn", "The new settings did not work (${reason(e)}). " + if (back) "The old ones are back." else "The VPN is off.")
                    state.update { it.copy(busy = false, error = why) }
                    if (!back) RestoreJob.ifNeeded(context) // the network went away just now: again when there is one
                    "Could not apply the new VPN settings: $why " + if (back) "Your previous settings were kept." else "The VPN is off."
                }
            } else {
                try {
                    store.saveVpn(client, settings)
                    store.directExit = exit
                } catch (e: ApiError) {
                    log.error("vpn", "The new settings could not be saved")
                    return@withContext e.message
                }
                store.vpnWanted = wasWanted
                state.update { it.copy(client = client, error = null).using(settings, exit) }
                null
            }
        }
    }

    fun forget() = scope.launch(Dispatchers.IO) {
        changes.withLock {
            val oldClient = store.vpnClient
            if (state.value.on) down("removed from this phone")
            store.saveVpn(null, null)
            store.directExit = null
            prefs.connectedSinceMs = 0L
            prefs.clearExit(oldClient)
            state.value = PhoneVpn()
        }
    }

    /** Only to compare with what the server has for this phone. */
    override fun savedSettings(): String? = store.vpnSettings

    fun switch(on: Boolean) = scope.launch(Dispatchers.IO) {
        set(on)
        if (on && !state.value.on && !store.vpnWorked && store.wasOnBefore) goBack(byItself = true) // the new settings do not even start
    }

    /** After a restart of the phone or an update of the app: as it was. */
    suspend fun restore() {
        if (!needsPermission()) set(true, onlyWhenWanted = true)
    }

    private suspend fun set(on: Boolean, onlyWhenWanted: Boolean = false) = changes.withLock {
        // Asked here, because the user can have switched it off while this waited.
        if (onlyWhenWanted && !store.vpnWanted) return@withLock
        val settings = store.vpnSettings
        if (settings == null && !on) down("no settings on this phone")
        if (settings == null) {
            state.update { it.copy(client = null, error = null) }
            return@withLock
        }
        // Android's Always-on VPN and the restart both ask: a second start would break off the first connection.
        if (on && state.value.on) {
            store.vpnWanted = true
            return@withLock
        }
        state.update { it.copy(busy = true, error = null).using(settings, store.directExit) }
        val error = try {
            if (on) up(ready(settings)) else down("switched off in the app")
            store.vpnWanted = on
            null
        } catch (e: Exception) {
            log.error("vpn", "The VPN could not be ${if (on) "started" else "stopped"}: ${reason(e)}")
            backendError(e)
        }
        state.update { it.copy(busy = false, error = error) }
    }

    /** For the log: the kind of fault, not its message. */
    private fun reason(e: Exception): String = when (e) {
        is ApiError -> "the settings can't be used"
        is BackendException -> e.reason.name
        else -> e.javaClass.simpleName
    }

    private fun backendError(e: Exception): String = when (e) {
        is ApiError -> e.message ?: "The VPN could not be started."
        is BackendException -> when (e.reason) {
            BackendException.Reason.VPN_NOT_AUTHORIZED -> "Android has not allowed this app to use a VPN yet."
            BackendException.Reason.DNS_RESOLUTION_FAILURE -> "The VPN server's name could not be found. Check the internet connection."
            else -> "The VPN could not be started."
        }
        else -> "The VPN could not be started."
    }

    /** Asks WireGuard whether the server has answered lately, plus bytes and Android VPN flags. */
    override fun look() {
        if (!state.value.on) return
        val stats = try {
            backend.getStatistics(tunnel)
        } catch (_: Exception) { // going down just now
            return
        }
        // Straight to an exit node only that one counts: the internet does not need the server. While nothing goes out it
        // is the server, and that is no connection yet.
        val held = state.value.held
        val exit = store.directExit?.publicKey.takeIf { state.value.exit != null && !held }
        val latest = stats.peers().filter { exit == null || it.toBase64() == exit }
            .maxOfOrNull { stats.peer(it)?.latestHandshakeEpochMillis() ?: 0L } ?: 0L
        if (latest > 0L && !store.vpnWorked) store.vpnWorked = true
        val rx = stats.totalRx()
        val tx = stats.totalTx()
        val flags = readSystemFlags()
        val now = SystemClock.elapsedRealtime()
        val passed = if (lookedAt == 0L) 0L else now - lookedAt
        lookedAt = now
        val before = state.value.answered
        val silent = flow.dead(now, rx, tx) && exit == null
        // WireGuard renews within 3 minutes while there is traffic; the server uses the same limit.
        state.update {
            if (!it.on) it else it.copy(
                answered = !held && !silent && latest > 0L && System.currentTimeMillis() - latest < HANDSHAKE_MS,
                silent = silent,
                lastHandshakeMs = latest,
                rxBytes = rx,
                txBytes = tx,
                rxSpeed = FirstLogic.speed(it.rxBytes, rx, passed),
                txSpeed = FirstLogic.speed(it.txBytes, tx, passed),
                alwaysOn = flags.first,
                lockdown = flags.second,
                blocks = blocks(flags.second),
                late = if (latest > 0L) "" else it.late,
            )
        }
        val after = state.value
        if (after.answered && !before) {
            log.info("vpn", "The VPN server answers")
        } else if (before && after.on && !after.answered) {
            log.warn("vpn", if (after.silent) "The VPN server takes what is sent, and nothing comes back" else "No answer from the VPN server for ${HANDSHAKE_MS / 60_000} minutes")
        }
    }

    /** Non-secret config summary for leak checks and display. Never returns keys or raw settings. */
    fun currentConfigSummary(): ConfigSummary? = store.vpnSettings?.let { PhoneLogic.parseConfigSummary(used(it)) }

    /** Checks Android's active VPN DNS servers and routes locally (no external request). */
    suspend fun checkLeaks(): LeakReport = PhoneLeaks.check(context, state.value.on, currentConfigSummary())

    /** Android tells it only while the VPN is on. */
    private fun blocks(now: Boolean?): Boolean? = if (now == null) prefs.blocks else now.also { if (it != prefs.blocks) prefs.blocks = it }

    private fun readSystemFlags(): Pair<Boolean?, Boolean?> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null to null
        val alwaysOn = try {
            backend.isAlwaysOn
        } catch (_: Exception) { // service not bound or shutting down
            null
        }
        val lockdown = try {
            backend.isLockdownEnabled
        } catch (_: Exception) {
            null
        }
        return alwaysOn to lockdown
    }

    companion object {
        private const val HANDSHAKE_MS = 180_000L
        private const val BIND_MS = 5_000L
        private const val NAME_MS = 3_000L

        /** What Android notes when the user allows a VPN from this app. */
        private const val ALLOWED_VPN = "android:activate_vpn"

        /** WireGuard's service, as its library puts it in the manifest. */
        private const val STRAIGHT_MS = 20_000L
        private const val SERVICE = "com.wireguard.android.backend.GoBackend\$VpnService"

        fun parse(settings: String): Config = try {
            Config.parse(settings.byteInputStream())
        } catch (_: BadConfigException) {
            throw ApiError("The VPN settings from the server can't be used on this phone.")
        } catch (_: IOException) {
            throw ApiError("The VPN settings from the server can't be used on this phone.")
        }

        /** A device name the server accepts, from what the phone is called. */
    }
}
