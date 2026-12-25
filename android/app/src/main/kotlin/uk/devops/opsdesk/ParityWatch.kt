package uk.devops.opsdesk

import android.content.Context
import androidx.core.content.edit
import java.time.ZoneId
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** The options of "This phone" and the last alerts. Nothing secret. */
class ParityPrefs(context: Context) {
    private val prefs = context.getSharedPreferences("parity", Context.MODE_PRIVATE)

    /** "Install updates by itself": on unless it was switched off, as on Windows. */
    var autoUpdate: Boolean
        get() = prefs.getBoolean("auto_update", true)
        set(value) = prefs.edit { putBoolean("auto_update", value) }

    var mutedUntilMs: Long
        get() = prefs.getLong("muted_until", 0L)
        set(value) = prefs.edit { putLong("muted_until", value) }

    val recent: List<RecentAlert> get() = ParityLogic.read(prefs.getString("recent", null))

    /** The alerts that were open the last time; null before the first time. */
    val known: Set<String>? get() = prefs.getStringSet("known", null)?.toSet()

    fun saveAlerts(recent: List<RecentAlert>, known: Set<String>) = prefs.edit {
        putString("recent", ParityLogic.write(recent))
        putStringSet("known", known)
    }

    fun forgetAlerts() = prefs.edit {
        remove("recent")
        remove("known")
    }
}

data class WatchState(
    val status: ServerStatus? = null,
    /** The last question got an answer. */
    val reachable: Boolean = false,
    val recent: List<RecentRow> = emptyList(),
    val mutedUntilMs: Long = 0L,
    val autoUpdate: Boolean = true,
)

/** What the Windows app reads for its lists and menu: alerts, devices, and the server's name and version. */
class ServerWatch(context: Context) {
    private val prefs by lazy { ParityPrefs(context) }
    private val state by lazy {
        MutableStateFlow(WatchState(recent = ParityLogic.rows(prefs.recent), mutedUntilMs = prefs.mutedUntilMs, autoUpdate = prefs.autoUpdate))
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
                if ("alerts" !in status.missing) {
                    val recent = ParityLogic.remember(
                        prefs.recent,
                        ParityLogic.fresh(prefs.known, status.alerts),
                        System.currentTimeMillis(),
                    )
                    prefs.saveAlerts(recent, status.alerts.map { it.id }.toSet())
                    state.update { it.copy(recent = ParityLogic.rows(recent)) }
                }
                state.update { it.copy(status = status, reachable = true) }
            }
        }
    }

    /** With the sign-in also goes what it brought here. The options stay. */
    fun forget() = synchronized(saving) {
        round++
        prefs.forgetAlerts()
        state.update { it.copy(status = null, reachable = false, recent = emptyList()) }
    }

    fun muted(): Boolean = ParityLogic.muted(prefs.mutedUntilMs, System.currentTimeMillis())

    fun mute(tomorrow: Boolean) = setMute(ParityLogic.muteUntil(System.currentTimeMillis(), tomorrow, ZoneId.systemDefault()))

    fun unmute() = setMute(0L)

    private fun setMute(until: Long) {
        prefs.mutedUntilMs = until
        state.update { it.copy(mutedUntilMs = until) }
    }

    fun mayInstallAlone(): Boolean = prefs.autoUpdate

    fun installAlone(on: Boolean) {
        prefs.autoUpdate = on
        state.update { it.copy(autoUpdate = on) }
    }
}
