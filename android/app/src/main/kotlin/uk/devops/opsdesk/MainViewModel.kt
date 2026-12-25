package uk.devops.opsdesk

import android.app.Application
import android.os.Build
import android.os.SystemClock
import android.widget.Toast
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChangedBy
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** DESK is the screens themselves, with their own sign-in. */
enum class Step { SERVER, TRUST, DESK }

/** What the app itself last heard from the server. */
enum class Link { LOOKING, OK, AWAY, SIGNED_OUT }

data class Server(val address: String, val pin: String?)

data class Ui(
    val step: Step = Step.SERVER,
    /** What stands in the address field. */
    val address: String = "",
    val error: String? = null,
    val busy: Boolean = false,
    /** The certificate to accept or not, on Step.TRUST. */
    val certificate: UntrustedCertificate? = null,
    /** The chosen server; null until there is one. */
    val server: Server? = null,
    val link: Link = Link.LOOKING,
    /** Why there is no answer, on Link.AWAY. */
    val why: String = "",
    /** What lies over the screens: "vpn", the first page, "pc", the settings of this phone, or "" for nothing. */
    val section: String = "",
    /** Where Back goes from the settings of this phone. */
    val before: String = "",
    /** A higher number is a new page. */
    val page: Int = 0,
    /** The page itself could not be shown, and why. */
    val failed: String? = null,
    /** Somewhere a notification wants to go. */
    val place: String? = null,
    val scheme: String? = null,
    val row: DeskBridge.Row = DeskBridge.Row("idle"),
    /** Goes up when the page asks how the app is doing. */
    val asked: Int = 0,
    /** Android's own page for allowing updates has to open. */
    val allowUpdates: Boolean = false,
    /** To ask once, now that someone has just signed in. */
    val offer: UnlockOffer? = null,
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val home = app.app
    private val store = home.store
    private val updater = home.updater
    val phone = home.vpn.phone

    private val disk = Dispatchers.IO.limitedParallelism(1) // what is saved stays in order
    private val limiter = DeskBridge.Limiter()

    /** Of whoever is signed in; null when nobody is. */
    private var session: Api? = null
    private var looking: Job? = null

    /** The page was opened while the server did not answer, so it has to load again when it does. */
    private var missed = false

    /** The page said that nobody is signed in: the next session is a new sign-in. */
    private var signingIn = false
    private var answered = false

    /** Where the page was, for the next one. */
    private var at: String? = null
    private var crashedAt = 0L

    private var checking = false // for an update
    private var said = "" // what the last press of an update button led to

    private val state = MutableStateFlow(Ui(address = store.address.orEmpty(), scheme = store.scheme, section = "vpn"))
    val ui = state.asStateFlow()

    init {
        val address = store.address
        if (address != null) {
            val cookie = store.cookie
            DeskCookies.seed(address, cookie)
            if (cookie != null) session = Api(address, store.pin, cookie)
            state.update { it.copy(step = Step.DESK, server = Server(address, store.pin)) }
        }
        viewModelScope.launch { updater.ui.collect { showRow() } }
        // The way to the server has changed: look again, once the connection has settled.
        viewModelScope.launch {
            phone.distinctUntilChangedBy { it.on }.drop(1).collect {
                delay(SETTLE_MS)
                if (state.value.link != Link.SIGNED_OUT) check()
            }
        }
    }

    // ------------------------------------------------------------ choosing the server

    fun connect(typed: String) {
        val address = Address.normalize(typed)
        if (address == null) {
            val why = if (typed.trim().startsWith("http://", ignoreCase = true)) {
                "OpsDesk uses https, not http. Change the start of the address to https://."
            } else {
                "Enter an address like vpn.example.org or 192.168.1.10:8090."
            }
            state.update { it.copy(address = typed, error = why) }
            return
        }
        connect(address, if (address == store.address) store.pin else null)
    }

    /** The user compared the fingerprint and accepted this certificate. */
    fun trust() {
        val cert = state.value.certificate ?: return
        connect(state.value.address, cert.sha256)
    }

    private fun connect(address: String, pin: String?) {
        if (state.value.busy) return
        state.update { it.copy(address = address, busy = true, error = null) }
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { Api(address, pin).start() }
                if (address != store.address) {
                    if (store.address != null) home.log.clear() // it is for the server that goes
                    forgetSession()
                    withContext(disk) { Passkeys.forget(home) } // it was made for the server that goes
                }
                store.saveServer(address, pin)
                state.update { it.copy(step = Step.DESK, certificate = null, server = Server(address, pin)) }
                newPage(startAfresh = true)
                check()
            } catch (e: UntrustedCertificate) {
                state.update { it.copy(step = Step.TRUST, certificate = e) }
            } catch (e: Moved) {
                state.update { it.copy(step = Step.SERVER, address = e.address, error = e.message) }
            } catch (e: ApiError) {
                state.update { it.copy(error = e.message) }
            } finally {
                state.update { it.copy(busy = false) }
            }
        }
    }

    /** The session of the server chosen until now is not for the next one. */
    private suspend fun forgetSession() {
        looking?.cancel()
        session = null
        withContext(disk) { store.cookie = null }
        DeskCookies.clear()
        home.watch.forget()
    }

    /** The address form. The chosen server stays until another one has answered. */
    fun otherServer() = state.update {
        it.copy(step = Step.SERVER, error = null, certificate = null, section = "", address = it.server?.address ?: it.address)
    }

    fun backToServer() {
        if (state.value.server == null || state.value.busy) return
        state.update { it.copy(step = Step.DESK, error = null, certificate = null) }
        newPage()
        check()
    }

    // ------------------------------------------------------------ the session

    /** For the native pages: the session of the screens, with its newest cookie. Null while nobody is signed in. */
    fun api(): Api? = session?.also { it.renewed(DeskCookies.get(it.base)) }

    /** Also without a session, for a server that has no sign-in. */
    fun apiOrNew(): Api = api() ?: state.value.server.let { Api(it?.address.orEmpty(), it?.pin, it?.address?.let(DeskCookies::get)) }

    /** [then] is called once nothing of the session is left on this phone. */
    fun signOut(then: () -> Unit = {}) {
        val old = api()
        if (old != null) home.log.info("sign-in", "Signed out in the app")
        looking?.cancel()
        state.update { it.copy(section = "", link = Link.SIGNED_OUT, place = null, offer = null) }
        viewModelScope.launch {
            forgetSession()
            newPage()
            then()
            // Best effort: the server also ends the session by itself after 12 hours.
            withContext(Dispatchers.IO) {
                try {
                    old?.signOut()
                } catch (_: ApiError) {
                    // Not reached: nothing more to do from here.
                }
            }
        }
    }

    /** The server, its certificate and the sign-in go. This phone's VPN stays. */
    fun forgetServer() {
        val old = api()
        viewModelScope.launch {
            forgetSession()
            home.log.clear()
            withContext(disk) {
                store.saveServer(null, null)
                store.scheme = null
                Passkeys.forget(home)
            }
            at = null
            state.update { Ui(row = it.row, page = it.page + 1) }
            withContext(Dispatchers.IO) {
                try {
                    old?.signOut()
                } catch (_: ApiError) {
                    // Not reached: the server ends the session by itself.
                }
            }
        }
    }

    private fun signedIn(on: Boolean) {
        val server = state.value.server ?: return
        if (!on) {
            // Only this side: the page is already asking for a new session, and its cookie must stay.
            looking?.cancel()
            sessionEnded()
            missed = false
            signingIn = true
            home.watch.forget()
            state.update { it.copy(link = Link.SIGNED_OUT, offer = null) }
            viewModelScope.launch(disk) { store.cookie = null }
            return
        }
        val cookie = DeskCookies.get(server.address)
        if (cookie != null) {
            session = Api(server.address, server.pin, cookie) // a new one: a new session has another token
            viewModelScope.launch(disk) {
                store.cookie = cookie
                home.log.again()
            }
        }
        check() // the page also says "on" when the server did not answer
    }

    private fun sessionEnded() {
        if (session != null) home.log.warn("sign-in", "The sign-in has ended")
        session = null
    }

    // ------------------------------------------------------------ is the server there

    /** Asks the server now, and while it does not answer again and again, as long as someone is looking. */
    fun check() {
        val server = state.value.server ?: return
        if (state.value.step != Step.DESK) return
        looking?.cancel()
        looking = viewModelScope.launch {
            var pause = RETRY_FIRST_MS
            while (true) {
                if (home.onScreen && look(server)) break
                delay(pause)
                pause = (pause * 2).coerceAtMost(RETRY_MOST_MS)
            }
        }
    }

    /** False when it is worth asking again. */
    private suspend fun look(server: Server): Boolean {
        val asking = Api(server.address, server.pin, DeskCookies.get(server.address))
        val link = try {
            withContext(Dispatchers.IO) { asking.session() }
            Link.OK
        } catch (_: SignedOut) {
            Link.SIGNED_OUT
        } catch (e: UntrustedCertificate) {
            distrust(e)
            return true
        } catch (e: Moved) {
            state.update { it.copy(step = Step.SERVER, address = e.address, error = e.message, section = "") }
            return true
        } catch (e: ApiError) {
            if (!answered) missed = true
            state.update { it.copy(link = Link.AWAY, why = e.message.orEmpty()) }
            return false
        }
        // A server without sign-in has a session for everyone.
        if (link == Link.SIGNED_OUT) {
            sessionEnded()
            home.watch.forget()
        } else if (session == null) {
            session = asking
        }
        state.update { it.copy(link = link, why = "") }
        if (missed || state.value.failed != null) newPage()
        answered = true
        if (link == Link.OK && signingIn) {
            signingIn = false
            home.log.info("sign-in", "Signed in")
            // Signed in to set up the VPN: back to where that goes on.
            if (phone.value.client == null) state.update { it.copy(section = "vpn") }
            offer(server)
        }
        return true
    }

    /** After a complete sign-in: what is not chosen yet, the lock and a passkey, in one question. */
    private fun offer(server: Server) {
        val api = api() ?: return
        viewModelScope.launch {
            val prefs = PhonePrefs(home)
            val keys = PasskeyStore(home)
            val known = if (PasskeyRules.why(server.address, server.pin, Build.VERSION.SDK_INT) != null) {
                null
            } else {
                withContext(Dispatchers.IO) {
                    try {
                        PasskeyServer.parse(api.read("security.view"))
                    } catch (_: ApiError) {
                        null
                    }
                }
            }
            if (state.value.link == Link.SIGNED_OUT || state.value.server != server) return@launch
            // Removed on the server, or never added there: then the key here is of no use.
            val here = keys.of(server.address)
            if (known != null && here != null && PasskeyRules.orphan(here, known.ids, System.currentTimeMillis())) {
                withContext(disk) { Passkeys.forget(home) }
            }
            val offer = UnlockRules.offer(
                finger = UnlockPhone.hasFinger(home),
                lockOn = Unlock.gate(home).on.value,
                lockAsked = prefs.unlockAsked,
                passkeyFits = known?.at == server.address && keys.of(server.address) == null,
                passkeyAsked = prefs.passkeyAsked == server.address,
            )
            state.update { it.copy(offer = offer) }
        }
    }

    /** Whatever the answer is, it is not asked again. */
    fun closeOffer(offer: UnlockOffer) {
        val prefs = PhonePrefs(home)
        if (offer.lock) prefs.unlockAsked = true
        if (offer.passkey) prefs.passkeyAsked = state.value.server?.address
        state.update { it.copy(offer = null) }
    }

    fun tryAgain() {
        state.update { it.copy(link = Link.LOOKING) }
        if (state.value.failed != null) newPage()
        check()
    }

    private fun distrust(e: UntrustedCertificate) = state.update {
        it.copy(step = Step.TRUST, address = it.server?.address ?: it.address, certificate = e, section = "", error = null)
    }

    /** The page met a certificate that is not the accepted one; [seen] is its fingerprint. */
    fun refused(seen: String?) {
        val now = state.value
        if (now.step != Step.DESK) return
        if (seen != null && seen != now.server?.pin) {
            looking?.cancel()
            distrust(UntrustedCertificate(seen, changed = now.server?.pin != null))
        } else {
            state.update { it.copy(link = Link.AWAY, why = "The server's certificate is no longer valid.") }
        }
    }

    // ------------------------------------------------------------ the page

    fun startAddress(): String? = at

    private fun newPage(startAfresh: Boolean = false) {
        if (startAfresh) at = null
        missed = false
        answered = false
        home.busy = false
        state.update { it.copy(page = it.page + 1, failed = null) }
    }

    /** [address] is null on a page that is not one of the app's own screens. */
    fun moved(address: String?) {
        if (address != null) at = address
    }

    fun pageFailed(why: String) {
        at = null
        state.update { it.copy(failed = why) }
        check()
    }

    /** Android ended the page, for memory or a fault: open it again, but not over and over. */
    fun crashed() {
        val now = SystemClock.elapsedRealtime()
        val again = crashedAt != 0L && now - crashedAt < CRASH_MS
        crashedAt = now
        newPage()
        if (again) state.update { it.copy(failed = "The page stopped working.") }
    }

    fun heard(message: DeskMessage) {
        when (message) {
            is DeskMessage.Session -> signedIn(message.on)
            is DeskMessage.Offline -> if (message.on || state.value.link == Link.AWAY) check()
            is DeskMessage.Scheme -> {
                store.scheme = message.id
                state.update { it.copy(scheme = message.id) }
            }
            is DeskMessage.Note -> if (!home.watch.muted() && limiter.allow(SystemClock.elapsedRealtime())) {
                home.notes.show(message.id, message.title, message.body, message.open, message.urgent)
            }
            is DeskMessage.Unnote -> home.notes.remove(message.id)
            is DeskMessage.Busy -> home.busy = message.on
            is DeskMessage.Vpn -> if (message.open == "away") closePhone() else openPhone(message.open.ifEmpty { "vpn" })
            is DeskMessage.Update -> when (message.act) {
                "check" -> checkUpdate()
                "install" -> installUpdate()
                else -> {
                    showRow()
                    state.update { it.copy(asked = it.asked + 1) }
                }
            }
        }
    }

    fun openPhone(section: String = "vpn") = state.update {
        it.copy(section = section, before = if (section == "pc" && it.section == "vpn") "vpn" else "")
    }

    fun backFromPhone() = state.update { it.copy(section = it.before, before = "") }

    fun closePhone() = state.update { it.copy(section = "") }

    /** From a notification. Any app can start this one, so only known places count. */
    fun open(place: String?) {
        if (place != null && DeskBridge.knownPlace(place)) state.update { it.copy(place = place, section = "") }
    }

    fun opened() = state.update { it.copy(place = null) }

    suspend fun lookAtPhone() = withContext(Dispatchers.IO) { home.vpn.look() }

    fun say(text: String) = Toast.makeText(home, text, Toast.LENGTH_LONG).show()

    // ------------------------------------------------------------ updates

    fun resumed() {
        if (said == ALLOW && updater.allowed()) said = ""
        showRow()
        if (state.value.link != Link.SIGNED_OUT) check()
        viewModelScope.launch { updater.check() }
    }

    private fun showRow() = state.update { it.copy(row = DeskBridge.row(updater.ui.value, checking, updater.allowed(), said)) }

    private fun checkUpdate() {
        if (checking || updater.ui.value.busy) return
        checking = true
        said = ""
        updater.idle() // what went wrong before no longer matters
        showRow()
        viewModelScope.launch {
            val before = store.updateChecked
            val found = updater.check(now = true)
            checking = false
            said = when {
                found != null -> ""
                store.updateChecked != before -> "latest"
                else -> "The release page did not answer. Try again later."
            }
            showRow()
        }
    }

    private fun installUpdate() {
        val release = updater.ui.value.release ?: return
        if (checking || updater.ui.value.busy) return
        if (!updater.allowed()) {
            said = ALLOW
            showRow()
            state.update { it.copy(allowUpdates = true) }
            return
        }
        said = ""
        viewModelScope.launch { updater.install(release) }
    }

    fun askedToAllow() = state.update { it.copy(allowUpdates = false) }

    private companion object {
        const val ALLOW = "allow"
        const val SETTLE_MS = 1_500L
        const val RETRY_FIRST_MS = 5_000L
        const val RETRY_MOST_MS = 60_000L
        const val CRASH_MS = 60_000L
    }
}
