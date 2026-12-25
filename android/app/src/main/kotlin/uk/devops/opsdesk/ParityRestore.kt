package uk.devops.opsdesk

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * After a restart there is often no network yet, and then [Vpn.restore] fails. The Windows app keeps trying; here
 * Android starts this once there is a network, and again later while it does not work.
 */
class RestoreJob : JobService() {
    private var work: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        work = app.scope.launch {
            if (wanted(app)) app.vpn.restore()
            jobFinished(params, wanted(app))
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        work?.cancel()
        return wanted(app)
    }

    companion object {
        private const val ID = 3 // 1 and 2 are UpdateJob's
        private const val WAIT_MS = 30_000L

        private fun wanted(app: OpsDeskApp) = app.store.vpnWanted && app.store.vpnSettings != null && !app.vpn.phone.value.on && !app.vpn.needsPermission()

        /** Does nothing when the VPN is already back, or was off. */
        fun ifNeeded(context: Context) {
            if (!wanted(context.app)) return
            context.getSystemService(JobScheduler::class.java).schedule(
                JobInfo.Builder(ID, ComponentName(context, RestoreJob::class.java))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setBackoffCriteria(WAIT_MS, JobInfo.BACKOFF_POLICY_LINEAR)
                    .build(),
            )
        }
    }
}
