package uk.devops.opsdesk

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** The options of "This phone". Nothing secret. */
class ParityPrefs(context: Context) {
    private val prefs = context.getSharedPreferences("parity", Context.MODE_PRIVATE)

    /** "Install updates by itself": on unless it was switched off, as on Windows. */
    var autoUpdate: Boolean
        get() = prefs.getBoolean("auto_update", true)
        set(value) = prefs.edit { putBoolean("auto_update", value) }
}

data class WatchState(
    val status: ServerStatus? = null,
    /** The last question got an answer. */
    val reachable: Boolean = false,
    val autoUpdate: Boolean = true,
)

/** The server's name, version and lost exit nodes. */
class ServerWatch(context: Context) {
    private val prefs by lazy { ParityPrefs(context) }
    private val state by lazy {
        MutableStateFlow(WatchState(autoUpdate = prefs.autoUpdate))
    }
    val ui by lazy { state.asStateFlow() }
    private val one = Mutex()
    private val saving = Any()
    private var round = 0 // goes up when the server or the person changes

    /** Asks the server once. [api] is null while nobody is signed in. Says nothing itself: the screens already do. */
    suspend fun refresh(api: Api?) = one.withLock {
        if (api == null) {
            state.update { it.copy(status = null, reachable = false) }
            return@withLock
        }
        val mine = synchronized(saving) { round }
        withContext(Dispatchers.IO) {
            val status = try {
                ParityLogic.status(api.read("app.status"))
            } catch (_: SignedOut) {
                state.update { it.copy(status = null, reachable = false) }
                return@withContext
            } catch (_: ApiError) {
                state.update { it.copy(reachable = false) }
                return@withContext
            }
            synchronized(saving) {
                if (mine != round) return@withContext // an answer of the server before this one
                state.update { it.copy(status = status, reachable = true) }
            }
        }
    }

    /** With the sign-in also goes what it brought here. The options stay. */
    fun forget() = synchronized(saving) {
        round++
        state.update { it.copy(status = null, reachable = false) }
    }

    fun mayInstallAlone(): Boolean = prefs.autoUpdate

    fun installAlone(on: Boolean) {
        prefs.autoUpdate = on
        state.update { it.copy(autoUpdate = on) }
    }
}
