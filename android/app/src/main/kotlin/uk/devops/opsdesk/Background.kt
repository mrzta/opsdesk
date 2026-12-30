package uk.devops.opsdesk

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import androidx.core.content.IntentCompat
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/** Looks for a new version twice a day and installs it while the app is not on the screen. */
class UpdateJob : JobService() {
    private var work: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        work = app.scope.launch {
            val release = app.updater.check(now = true)
            if (release != null && app.updater.allowed() && ParityPrefs(app).autoUpdate && quiet()) app.updater.installWaited(release, ::quiet)
            jobFinished(params, false)
        }
        return true
    }

    /** An update closes the app: not while someone looks at it, not halfway a change of the exit node, and not when traffic would go past the VPN. */
    private fun quiet() = !app.onScreen && !app.exits.ui.value.changing && ParityLogic.mayUpdate(app.vpn.phone.value, app.store.vpnWanted)

    override fun onStopJob(params: JobParameters): Boolean {
        work?.cancel()
        return true
    }

    companion object {
        private const val REGULAR = 1
        private const val SOON = 2

        fun schedule(context: Context) {
            val jobs = context.getSystemService(JobScheduler::class.java)
            if (jobs.getPendingJob(REGULAR) != null) return
            jobs.schedule(job(context, REGULAR).setPeriodic(12 * 3600_000L).setPersisted(true).build())
        }

        /** The app was just left, or the VPN is off, and a new version is known: a good moment. */
        fun soonIfWaiting(context: Context) {
            val app = context.app
            if (app.updater.ui.value.release == null || !app.updater.allowed() || !ParityPrefs(context).autoUpdate) return
            context.getSystemService(JobScheduler::class.java)
                .schedule(job(context, SOON).setMinimumLatency(60_000L).build())
        }

        private fun job(context: Context, id: Int) = JobInfo.Builder(id, ComponentName(context, UpdateJob::class.java))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
    }
}

/** What Android says about an update that was handed to it. */
class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != RESULT) return
        val app = context.app
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        when (status) {
            PackageInstaller.STATUS_SUCCESS -> Unit // the new version says so itself when it starts
            PackageInstaller.STATUS_PENDING_USER_ACTION -> app.log.info("update", "Android asks before it installs the update")
            else -> app.log.error(
                "update",
                "Android refused the update: status $status ${intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()}".trim(),
            )
        }
        when (status) {
            PackageInstaller.STATUS_SUCCESS -> Unit // the new version is already in place
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val ask = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
                if (app.onScreen && ask != null) {
                    context.startActivity(ask.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    app.updater.idle()
                } else {
                    // Android wants to ask, and nobody is looking: the app offers it when it is opened.
                    val id = intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, -1)
                    if (id >= 0) context.packageManager.packageInstaller.abandonSession(id)
                    app.updater.idle()
                }
            }
            PackageInstaller.STATUS_FAILURE_ABORTED -> app.updater.idle()
            PackageInstaller.STATUS_FAILURE_BLOCKED ->
                app.updater.failed("The phone blocked the update. On a Galaxy phone, turn Auto Blocker off for it.")
            else -> app.updater.failed("Android did not install the update.")
        }
    }

    companion object {
        const val RESULT = "uk.devops.opsdesk.UPDATE_RESULT"
    }
}

/** The VPN comes back after the phone restarted or the app was updated, when it was on. */
class RestoreReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val pending = goAsync()
        context.app.scope.launch {
            try {
                // First: Android ends a receiver after about 10 seconds, and starting the VPN can take longer.
                RestoreJob.ifNeeded(context)
                context.app.vpn.restore()
            } finally {
                WidgetVpnProvider.updateAll(context)
                pending.finish()
            }
        }
    }
}
