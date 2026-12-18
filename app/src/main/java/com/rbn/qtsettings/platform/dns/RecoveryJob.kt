package com.rbn.qtsettings.platform.dns

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import cc.skysparkle.sparkledns.DohVpnService

/** Best effort only. Android can delay jobs, particularly after a force stop. */
class RecoveryJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        if (!DohVpnService.startingOrActive) SparkleBridge.restore(this, forget = false)
        if (SparkleBridge.keepStrict(this) || !SparkleBridge.owns(this)) getSystemService(JobScheduler::class.java)?.cancel(ID)
        return false
    }

    override fun onStopJob(params: JobParameters) = false

    companion object {
        private const val ID = 4202
        fun schedule(context: Context) {
            runCatching {
                val jobs = context.getSystemService(JobScheduler::class.java) ?: return
                if (jobs.getPendingJob(ID) == null) {
                    jobs.schedule(JobInfo.Builder(ID, ComponentName(context, RecoveryJob::class.java))
                        .setPeriodic(15 * 60_000L).setPersisted(true).build())
                }
            }
        }
    }
}
