package uk.devops.opsdesk

import android.app.Application
import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/** What outlives a screen: the phone's own VPN connection and the updater. */
class OpsDeskApp : Application() {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    val log by lazy { AppLog(this, scope) }
    val store by lazy { SessionStore(this) }
    val vpn by lazy { Vpn(this, store, scope) }
    val updater by lazy { Updater(this, store) }
    val notes by lazy { Notes(this) }
    val watch by lazy { ServerWatch(this) }

    /** One for the whole app: leaving a page must not stop a change halfway. */
    val exits by lazy { ExitController(PhonePrefs(this), log) }

    /** The screens are in the middle of something, an upload or an open terminal: not the time for an update. */
    @Volatile var busy = false

    /** An update closes the app, so by itself it only installs while nobody is looking at it. */
    @Volatile var onScreen = false

    override fun onCreate() {
        super.onCreate()
        log.start()
        vpn.listenForAlwaysOn()
        UpdateJob.schedule(this)
    }
}

val Context.app: OpsDeskApp get() = applicationContext as OpsDeskApp
