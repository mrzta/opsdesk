package uk.devops.opsdesk

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

data class PendingExitConfirm(
    val node: String,
    val label: String,
    val warning: String,
    /** The server asks this; nobody on this phone chose it. */
    val fromServer: Boolean = false,
) {
    val title get() = if (fromServer) "Send all traffic through the VPN?" else "Switch to $label?"
    val yes get() = if (fromServer) "Allow" else "Choose $label"
}

data class ExitUiState(
    val loading: Boolean = false,
    val changing: Boolean = false,
    val changingTo: String? = null,
    val reloadingConfig: Boolean = false,
    val snapshot: LinksSnapshot? = null,
    val lastKnownExit: String? = null,
    val signedOut: Boolean = false,
    val result: String? = null,
    val error: String? = null,
    val pendingConfirm: PendingExitConfirm? = null,
)

/** What [ExitController] needs of [Vpn], so that it can be tested without a phone. */
interface ExitVpn {
    val phone: StateFlow<PhoneVpn>

    /** Only to compare with what the server has for this phone. */
    fun savedSettings(): String?

    /** Null when it worked, otherwise why not. */
    suspend fun replaceSettings(client: String, settings: String): String?

    fun look()
}

/** The last known exit node of each device. */
interface ExitMemory {
    fun lastExit(client: String?): String?
    fun saveLastExit(client: String?, node: String)
}

/**
 * Loads and changes this phone's exit node. There is one for the whole app: the page and the widget share it.
 *
 * Rules:
 * - Only this phone's own client name is ever sent.
 * - `links.set_exit` is sent at most once per tap (never retried on timeout/drop), and one change runs at a time.
 * - After a change, `links.list` is re-read with retries so the UI shows what the server chose.
 * - When `new_config: true` (or when the server already sends everything), settings are fetched and applied via
 *   [ExitVpn.replaceSettings] so the VPN stays on and keeps working if fetching fails.
 */
class ExitController(
    private val memory: ExitMemory,
    /** For the app's log: how a change ended, and whether it worked. */
    private val note: (Boolean, String) -> Unit = { _, _ -> },
    private val pause: suspend (Long) -> Unit = { delay(it) },
) {
    constructor(prefs: PhonePrefs, log: AppLog) : this(
        object : ExitMemory {
            override fun lastExit(client: String?): String? = prefs.lastExit(client)
            override fun saveLastExit(client: String?, node: String) = prefs.saveLastExit(client, node)
        },
        { worked, text -> if (worked) log.info("exit", text) else log.error("exit", text) },
    )

    private val state = MutableStateFlow(ExitUiState())
    val ui = state.asStateFlow()
    private val apiLock = Mutex()

    /** Goes up with every change: a list that was asked for before it is out of date. */
    private val round = AtomicInteger()

    fun seedLastKnown(client: String?) {
        state.update { it.copy(lastKnownExit = memory.lastExit(client)) }
    }

    /** A no to more traffic holds until the app is started again. */
    @Volatile private var refused = emptySet<String>()

    fun dismissConfirm() {
        state.value.pendingConfirm?.let { if (it.fromServer) refused = refused + it.node }
        state.update { it.copy(pendingConfirm = null) }
    }

    fun clearMessage() = state.update { it.copy(result = null, error = null) }

    suspend fun load(api: ExitApi?, client: String?, vpn: ExitVpn, allowAutoReload: Boolean = true) {
        val lastKnown = memory.lastExit(client)
        if (api == null || client == null) {
            state.update {
                it.copy(
                    loading = false,
                    snapshot = null,
                    lastKnownExit = lastKnown,
                    signedOut = api == null,
                    error = null,
                    pendingConfirm = null,
                )
            }
            return
        }
        if (state.value.changing) return
        val mine = round.get()
        state.update { it.copy(loading = true, lastKnownExit = lastKnown, signedOut = false) }
        var end: (ExitUiState) -> ExitUiState = { it }
        try {
            val loaded = withContext(Dispatchers.IO) { apiLock.withLock { PhoneLogic.parseLinks(api.read("links.list")) } }
            if (mine == round.get()) {
                val serverExit = loaded.exits[client].orEmpty()
                memory.saveLastExit(client, serverExit)
                val ask = if (allowAutoReload) moreTraffic(loaded, client, serverExit, vpn) else null
                end = {
                    it.copy(
                        snapshot = loaded,
                        lastKnownExit = serverExit,
                        signedOut = false,
                        error = null,
                        // The news of the last change is no longer true when the exit was changed elsewhere.
                        result = if (serverExit == lastKnown) it.result else null,
                        // What was asked because of the server is only true for the exit it had then.
                        pendingConfirm = it.pendingConfirm?.takeIf { old -> !old.fromServer || old.node == serverExit } ?: ask,
                    )
                }
            }
        } catch (_: SignedOut) {
            if (mine == round.get()) end = {
                it.copy(
                    signedOut = true, snapshot = null, lastKnownExit = lastKnown, pendingConfirm = null,
                    error = "Connect to choose another exit node.",
                )
            }
        } catch (e: ApiError) {
            if (mine == round.get()) end = { it.copy(error = e.message) }
        } finally {
            // Also when the page closed meanwhile: otherwise the list would stay "loading" on the next one.
            state.update { (if (it.changing) it else end(it)).copy(loading = false) }
        }
    }

    /** What to ask when the server sends all traffic of this phone through the VPN, and the phone does not do so yet. */
    private fun moreTraffic(links: LinksSnapshot, client: String, exit: String, vpn: ExitVpn): PendingExitConfirm? {
        if (exit.isEmpty() || exit in refused) return null
        val more = PhoneLogic.shouldReloadSettings(
            freshConfig = false,
            serverDeviceFull = links.device(client)?.full,
            localTraffic = vpn.phone.value.traffic,
        )
        if (!more) return null
        val text = "The server wants to send more through the VPN of this phone than you agreed to. ALL internet traffic of this phone " +
            "then goes through the server. If you did not expect it, choose Cancel and nothing changes."
        return PendingExitConfirm(exit, exit, text, fromServer = true)
    }

    fun requestChange(targetNode: String, client: String, vpn: ExitVpn): Boolean {
        if (state.value.changing) return false
        val snap = state.value.snapshot
        val route = snap?.let { PhoneLogic.exitRoute(it, client) }
        if (route != null && !route.canChoose) {
            state.update { it.copy(error = route.cantChooseReason) }
            return false
        }
        val label = targetNode.ifEmpty { "This server" }
        val becomesFull = PhoneLogic.needsAllTrafficConfirm(snap, client, targetNode, vpn.phone.value.traffic)
        val node = if (targetNode.isNotEmpty()) snap?.exitNodes?.firstOrNull { it.name == targetNode } else null

        if (becomesFull || (node != null && !node.reachable)) {
            val parts = mutableListOf<String>()
            if (becomesFull) {
                parts += "This phone currently sends only home-network traffic through the VPN. Choosing $label sends all internet traffic through the VPN instead."
            }
            if (node != null && !node.reachable) {
                parts += if (node.lostSeconds > 0) {
                    "$label is not answering right now. Your internet may be blocked until it answers again."
                } else {
                    "$label is still connecting right now."
                }
            }
            state.update {
                it.copy(pendingConfirm = PendingExitConfirm(targetNode, label, parts.joinToString(" ")))
            }
            return false
        }
        return true
    }

    /** Takes the one place for a change; false when the page or the widget already has it. */
    private fun begin(targetNode: String): Boolean {
        while (true) {
            val now = state.value
            if (now.changing) return false
            val next = now.copy(changing = true, changingTo = targetNode, pendingConfirm = null, result = null, error = null)
            if (state.compareAndSet(now, next)) break
        }
        round.incrementAndGet()
        return true
    }

    /** Call it in a scope that outlives the page: it must not stop between the server and the phone. */
    suspend fun choose(targetNode: String, api: ExitApi, client: String, vpn: ExitVpn) {
        if (!begin(targetNode)) return
        var done = Outcome()
        try {
            done = withContext(Dispatchers.IO) { change(targetNode, api, client, vpn) }
        } finally {
            state.update {
                it.copy(
                    changing = false,
                    changingTo = null,
                    reloadingConfig = false,
                    snapshot = done.links ?: moved(it.snapshot, client, done.actual),
                    lastKnownExit = done.actual ?: it.lastKnownExit,
                    signedOut = it.signedOut || done.signedOut,
                    error = done.error,
                )
            }
        }
        val actual = done.actual
        val wanted = targetNode.ifEmpty { "the own server" }
        if (done.error != null || actual == null) {
            note(false, "Choosing the exit node $wanted failed: ${done.error}")
            return
        }
        note(true, "Exit node chosen: $wanted")
        val news = ParityExit.told(api, vpn, actual)
        state.update { if (it.changing || it.lastKnownExit != actual) it else it.copy(result = news) }
    }

    /** How a change ended. [actual] is the exit node the server uses now; null when that is not known. */
    private class Outcome(
        val actual: String? = null,
        val links: LinksSnapshot? = null,
        val error: String? = null,
        val signedOut: Boolean = false,
    )

    private suspend fun change(targetNode: String, api: ExitApi, client: String, vpn: ExitVpn): Outcome {
        val ended = Outcome(error = "The server does not know this phone any more. Sign out, and sign in again.", signedOut = true)
        val other = try {
            apiLock.withLock { ParityExit.notThisPhone(api, client, vpn.savedSettings()) }
        } catch (_: SignedOut) {
            return ended
        }
        if (other != null) return Outcome(error = other)

        // Send the change exactly once. Never retry a write after a network drop.
        var answer: SetExitAnswer? = null
        var rejected: String? = null
        var lost: String? = null
        try {
            val input = JSONObject().put("device", client).put("node", targetNode)
            answer = apiLock.withLock { PhoneLogic.parseSetExitResult(api.change("links.set_exit", input)) }
        } catch (_: SignedOut) {
            return ended
        } catch (e: ApiError) {
            if (e.code.isNotEmpty()) {
                rejected = e.message ?: "The server refused that exit node."
            } else {
                lost = e.message ?: Api.UNREACHABLE
            }
        }

        // What the server really chose. After a lost answer the change can still be on its way: then look again.
        val sure = lost == null
        var signedOut = false
        val links = try {
            readWithRetry(api, if (rejected != null) 1 else RETRY_DELAYS_MS.size) { sure || it.exits[client].orEmpty() == targetNode }
        } catch (_: SignedOut) {
            signedOut = true
            null
        }
        val actual = if (links != null) links.exits[client].orEmpty() else answer?.node
        if (actual != null) memory.saveLastExit(client, actual)

        // Only choosing a node is a yes to all traffic, and only when the server really uses that node.
        val reload = targetNode.isNotEmpty() && rejected == null && actual == targetNode && PhoneLogic.shouldReloadSettings(
            freshConfig = answer?.newConfig == true,
            serverDeviceFull = links?.device(client)?.full,
            localTraffic = vpn.phone.value.traffic,
        )
        val reloadError = if (reload) reloadSettings(api, client, vpn) else null
        val error = rejected ?: reloadError ?: when {
            actual == null -> lost ?: "Could not check which exit node the server uses now. Try again in a moment."
            actual != targetNode -> "Exit node not changed. The server uses ${actual.ifEmpty { "its own internet connection" }}."
            else -> null
        }
        return Outcome(actual, links, error, signedOut)
    }

    /** The list as it was, with only this phone's exit node changed: for when it can't be read again. */
    private fun moved(old: LinksSnapshot?, client: String, node: String?): LinksSnapshot? {
        if (old == null || node == null || old.exits[client].orEmpty() == node) return old
        return old.copy(
            exits = if (node.isEmpty()) old.exits - client else old.exits + (client to node),
            home = old.home - client,
            dns = old.dns - client,
        )
    }

    private suspend fun reloadSettings(api: ExitApi, client: String, vpn: ExitVpn): String? {
        state.update { it.copy(reloadingConfig = true) }
        val settings = try {
            fetchSettingsWithRetry(api, client)
        } catch (e: ApiError) {
            return "${e.message} The previous settings are still active."
        }
        if (!ParityExit.sameDevice(vpn.savedSettings(), settings)) return ParityExit.otherDevice(client)
        return vpn.replaceSettings(client, settings)
    }

    /** Tries again while the way to the server settles, but not after a real answer from it. */
    private suspend fun fetchSettingsWithRetry(api: ExitApi, client: String): String {
        var last: ApiError? = null
        for (waitMs in SETTINGS_RETRY_DELAYS_MS) {
            if (waitMs > 0L) pause(waitMs)
            try {
                return apiLock.withLock { api.settings(client) }
            } catch (e: SignedOut) {
                throw e
            } catch (e: ApiError) {
                if (e.code.isNotEmpty()) throw e
                last = e
            }
        }
        throw last ?: ApiError(Api.UNREACHABLE)
    }

    /** Reads until the list is [enough], at most [attempts] times. The last one that could be read, or null. */
    private suspend fun readWithRetry(api: ExitApi, attempts: Int, enough: (LinksSnapshot) -> Boolean): LinksSnapshot? {
        var last: LinksSnapshot? = null
        for (waitMs in RETRY_DELAYS_MS.take(attempts)) {
            if (waitMs > 0L) pause(waitMs)
            try {
                val links = apiLock.withLock { PhoneLogic.parseLinks(api.read("links.list")) }
                last = links
                if (enough(links)) break
            } catch (e: SignedOut) {
                throw e
            } catch (_: ApiError) {
                // Keep retrying briefly while the VPN reconnects.
            }
        }
        return last
    }

    private companion object {
        val RETRY_DELAYS_MS = longArrayOf(0L, 600L, 1_000L, 1_500L, 2_000L, 2_500L, 2_500L)
        val SETTINGS_RETRY_DELAYS_MS = longArrayOf(0L, 800L, 1_500L, 2_000L)
    }
}
