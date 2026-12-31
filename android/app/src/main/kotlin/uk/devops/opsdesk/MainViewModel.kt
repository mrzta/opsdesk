package uk.devops.opsdesk

import android.app.Application
import android.widget.Toast
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The page that connects this phone: first the server, then the name and the password. */
data class Login(
    /** Somebody asked for it, also when this phone has a VPN. */
    val open: Boolean = false,
    /** By hand: without the camera. */
    val typing: Boolean = false,
    /** As it was typed. */
    val server: String = "",
    /** The server is there: now who. */
    val who: Boolean = false,
    val name: String = "",
    val busy: Boolean = false,
    val problem: String? = null,
    /** Where the server and the name come from, when nobody typed them. */
    val note: String? = null,
)

/** The question whether a one-time link may be used up, for [whom]. Without [found] something else than the person brought the link, and no server was asked yet. */
class Invited(val link: Invitation.Link, val found: Invitation.Found? = null) {
    val whom get() = found?.run { person.ifEmpty { device } }.orEmpty()
}

data class Ui(
    val login: Login = Login(),
    /** The settings of this phone lie over the first page. */
    val settings: Boolean = false,
    /** Signed in, but this phone has a VPN of another server: may that go? */
    val replace: Boolean = false,
    /** This phone has its connection now: switch it on. */
    val connect: Boolean = false,
    /** A new server's link, which belongs in the browser. */
    val link: String? = null,
    /** An invitation was pasted: this is asked before it is used up. */
    val invited: Invited? = null,
    /** What it gave, until somebody wrote the password down. Then the phone signs in with it. */
    val got: Invitation.Opened? = null,
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val home = app.app
    val phone = home.vpn.phone
    private var at: Api? = null
    private var waiting: SignedIn? = null
    private var invitedTo: Pair<Invitation.Link, Invitation.Found>? = null // an invitation that waits for the same question, not used yet

    private val state = MutableStateFlow(Ui())
    val ui = state.asStateFlow()

    private fun login(change: (Login) -> Login) = state.update { it.copy(login = change(it.login)) }

    // ------------------------------------------------------------ connecting this phone

    fun find(typed: String) {
        if (state.value.login.busy) return
        login { it.copy(problem = null, note = null) }
        if (Invitation.isJoin(typed)) {
            fill(typed)
            return
        }
        val invitation = try {
            Invitation.read(typed)
        } catch (e: ApiError) {
            login { it.copy(problem = e.message) }
            return
        }
        if (invitation != null) {
            look(invitation)
            return
        }
        if (Address.isLink(typed)) {
            state.update { it.copy(login = it.login.copy(server = "", problem = LINK), link = typed.filterNot(Char::isWhitespace)) }
            return
        }
        val addresses = Address.candidates(typed)
        if (addresses.isEmpty()) {
            login { it.copy(server = typed, problem = "Type a name like vpn.example.com, or a number like 203.0.113.25.") }
            return
        }
        login { it.copy(server = typed.trim(), busy = true, problem = null) }
        viewModelScope.launch {
            try {
                at = withContext(Dispatchers.IO) { Api.find(addresses) }
                login { it.copy(who = true, busy = false) }
            } catch (e: ApiError) {
                login { it.copy(busy = false, problem = why(e)) }
            }
        }
    }

    /** While the VPN waits for its own server nothing gets out, and that is not the fault of the one that is asked now. */
    private fun why(e: ApiError) = if (phone.value.on && !phone.value.answered) HELD else e.message

    // ------------------------------------------------------------ invitations

    /** A link opened the app. Any app can send one, so it only fills in the first page, or asks whether to join. */
    fun opened(link: String) {
        val now = state.value
        if (now.login.busy || now.replace || now.got != null || now.invited != null || !Invitation.isJoin(link)) return // never in place of a question
        Invitation.handed(link)?.let { whole ->
            state.update { it.copy(settings = false, invited = null, login = Login(open = true)) }
            try {
                Invitation.read(whole)?.let { ask(Invited(it)) } ?: login { it.copy(problem = NO_INVITATION) }
            } catch (e: ApiError) {
                login { it.copy(problem = e.message) }
            }
            return
        }
        state.update { it.copy(settings = false, invited = null, login = Login(open = true, typing = true)) }
        fill(link)
    }

    private fun fill(link: String) {
        try {
            val (server, name) = Invitation.join(link)
            login { it.copy(server = server, name = name, note = "It is for $name. Go on only if you know this server. The password is on the page of the invitation.") }
        } catch (e: ApiError) {
            login { it.copy(problem = e.message) }
        }
    }

    /** What the camera read: only the link of an invitation. Anything else that is on a wall stays there. */
    fun scanned(text: String) {
        val link = try {
            Invitation.read(text)
        } catch (e: ApiError) {
            login { it.copy(problem = e.message) }
            return
        }
        if (link == null) login { it.copy(problem = NO_INVITATION) } else find(text)
    }

    fun type(on: Boolean) = login { Login(open = it.open, typing = on) }

    /** Asks the server about the one-time link without using it up, and then the person, unless they said yes already. */
    private fun look(link: Invitation.Link, agreed: Boolean = false) {
        login { it.copy(busy = true, problem = null) }
        viewModelScope.launch {
            try {
                val found = withContext(Dispatchers.IO) { Invitation.look(link) }
                if (agreed) join(link, found) else ask(Invited(link, found))
            } catch (e: ApiError) {
                login { it.copy(busy = false, problem = why(e)) }
            }
        }
    }

    private fun ask(question: Invited) = state.update { it.copy(invited = question, login = it.login.copy(busy = false)) }

    /** The answer to that question. */
    fun answer(yes: Boolean) {
        val asked = state.value.invited ?: return
        state.update { it.copy(invited = null) }
        if (yes) if (asked.found == null) look(asked.link, agreed = true) else join(asked.link, asked.found)
    }

    private fun join(link: Invitation.Link, found: Invitation.Found, agreed: Boolean = false) {
        // Asked before the link is used: it works once, and a no must not use it up.
        if (!agreed && phone.value.client != null && home.store.server != Server(link.origin, found.pin)) {
            invitedTo = link to found
            state.update { it.copy(replace = true) }
            return
        }
        login { it.copy(busy = true, problem = null) }
        viewModelScope.launch {
            try {
                val device = withContext(Dispatchers.IO) { Invitation.enter(link, found, Person.phoneName(home), Person.machine(home)) }
                if (device != null) {
                    take(device, invitation = true, agreed = agreed)
                    return@launch
                }
                val pin = found.pin
                val got = withContext(Dispatchers.IO) { Invitation.open(link, pin) }
                if (got.settings.isNotEmpty()) {
                    take(SignedIn(Server(link.origin, pin), null, got.device, got.settings), invitation = true, agreed = agreed)
                    return@launch
                }
                // The server shows the password only now, and the person needs it for the next device.
                at = Api(link.origin, pin)
                state.update { it.copy(got = got, login = it.login.copy(server = link.origin, name = got.person, who = true, busy = false)) }
            } catch (e: ApiError) {
                home.log.warn("sign-in", "The invitation did not work: ${e.message}")
                login { it.copy(busy = false, problem = e.message) }
            }
        }
    }

    /** The password is written down. */
    fun noted() {
        val got = state.value.got ?: return
        state.update { it.copy(got = null) }
        signIn(got.person, got.password)
    }

    // ------------------------------------------------------------ signing in

    fun signIn(name: String, password: String) {
        val api = at ?: return
        if (state.value.login.busy) return
        if (name.isBlank() || password.isBlank()) {
            login { it.copy(name = name, problem = "Type your name and your password.") }
            return
        }
        login { it.copy(name = name.trim(), busy = true, problem = null) }
        viewModelScope.launch {
            try {
                val got = withContext(Dispatchers.IO) { Person.signIn(api, name, password, Person.phoneName(home), Person.machine(home)) }
                take(got)
            } catch (e: ApiError) {
                home.log.warn("sign-in", "Signing in did not work: ${e.message}")
                login { it.copy(busy = false, problem = e.message) }
            }
        }
    }

    /**
     * What a server gave for this phone. A VPN of another server that is here already is a question. After an [invitation] only the same address with the same
     * certificate is the same server: anybody can make one, and chooses where its name leads to. Who signs in proved to know the server.
     */
    private suspend fun take(got: SignedIn, invitation: Boolean = false, agreed: Boolean = false) {
        val same = agreed || if (invitation) home.store.server == got.server else withContext(Dispatchers.IO) { home.vpn.isOf(got.server.address) }
        if (phone.value.client != null && !same) {
            waiting = got
            state.update { it.copy(replace = true) }
        } else {
            use(got)
        }
    }

    /** The answer to whether the VPN of another server may go. */
    fun replace(yes: Boolean) {
        val invited = invitedTo
        invitedTo = null
        if (invited != null) { // the invitation is used only now
            state.update { it.copy(replace = false) }
            if (yes) join(invited.first, invited.second, agreed = true)
            return
        }
        val got = waiting
        waiting = null
        state.update { it.copy(replace = false, login = it.login.copy(busy = yes)) }
        if (!yes || got == null) return
        viewModelScope.launch {
            try {
                use(got)
            } catch (e: ApiError) {
                login { it.copy(busy = false, problem = e.message) }
            }
        }
    }

    private suspend fun use(got: SignedIn) {
        withContext(Dispatchers.IO) { home.vpn.setUp(got.device, got.settings, got.server, got.person) }
        home.log.info("sign-in", "Signed in")
        state.value = Ui(connect = true)
    }

    fun connected() = state.update { it.copy(connect = false) }

    fun linkOpened() = state.update { it.copy(link = null) }

    /** One step back: to the server, to the first page, or to the VPN that is here. */
    fun back() = login { if (it.who) it.copy(who = false, busy = false, problem = null) else if (it.typing) Login(open = it.open) else Login() }

    /** For another server: nothing may be on hold for the old one meanwhile. */
    fun otherServer() {
        home.vpn.switch(false)
        state.value = Ui(Login(open = true))
    }

    /** The VPN goes off, and with it everything this phone knows of the server. [then] is called after that. */
    fun signOut(then: () -> Unit = {}) {
        viewModelScope.launch {
            home.vpn.forget().join()
            home.log.info("sign-in", "Signed out in the app")
            state.value = Ui()
            then()
        }
    }

    // ------------------------------------------------------------ the pages

    fun settings(open: Boolean) = state.update { it.copy(settings = open) }

    suspend fun lookAtPhone() = withContext(Dispatchers.IO) { home.vpn.look() }

    fun say(text: String) = Toast.makeText(home, text, Toast.LENGTH_LONG).show()

    fun resumed() {
        viewModelScope.launch { home.updater.check() }
    }

    private companion object {
        const val HELD = "This phone's VPN is on, but its server does not answer, so nothing gets out. Disconnect first, then try again."
        const val NO_INVITATION = "That is not the code of an invitation. Whoever runs your server shows it on its web page: Invite by mail or link."
        const val LINK = "That link is for your browser, which opens it now. Make your account there, then add a person under People. The server, " +
            "name and password that you get there are for this page."
    }
}
