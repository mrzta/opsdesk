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
    /** As it was typed. */
    val server: String = "",
    /** The server is there: now who. */
    val who: Boolean = false,
    val name: String = "",
    val busy: Boolean = false,
    val problem: String? = null,
)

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
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val home = app.app
    val phone = home.vpn.phone
    private var at: Api? = null
    private var waiting: SignedIn? = null

    private val state = MutableStateFlow(Ui())
    val ui = state.asStateFlow()

    private fun login(change: (Login) -> Login) = state.update { it.copy(login = change(it.login)) }

    // ------------------------------------------------------------ connecting this phone

    fun find(typed: String) {
        if (state.value.login.busy) return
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
                val held = phone.value.on && !phone.value.answered // then nothing gets out, and it is not that server's fault
                login { it.copy(busy = false, problem = if (held) HELD else e.message) }
            }
        }
    }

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
                val other = phone.value.client != null && !withContext(Dispatchers.IO) { home.vpn.isOf(got.server.address) }
                if (other) {
                    waiting = got
                    state.update { it.copy(replace = true) }
                } else {
                    use(got)
                }
            } catch (e: ApiError) {
                home.log.warn("sign-in", "Signing in did not work: ${e.message}")
                login { it.copy(busy = false, problem = e.message) }
            }
        }
    }

    /** The answer to whether the VPN of another server may go. */
    fun replace(yes: Boolean) {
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

    /** A WireGuard file, which knows of no server page. */
    suspend fun useFile(name: String, settings: String) {
        withContext(Dispatchers.IO) { home.vpn.setUp(name, settings) }
        state.value = Ui(connect = true)
    }

    fun connected() = state.update { it.copy(connect = false) }

    fun linkOpened() = state.update { it.copy(link = null) }

    /** One step back: to the server, or to the VPN that is here. */
    fun back() = login { if (it.who) it.copy(who = false, busy = false, problem = null) else Login() }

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
        const val LINK = "That link is for your browser, which opens it now. Make your account there, then add a person under People. The server, " +
            "name and password that you get there are for this page."
    }
}
