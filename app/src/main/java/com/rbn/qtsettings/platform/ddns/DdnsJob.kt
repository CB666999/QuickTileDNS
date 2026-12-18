package com.rbn.qtsettings.platform.ddns

import android.app.job.JobParameters
import android.app.job.JobService
import android.os.Handler
import cc.skysparkle.sparkledns.TransferGuard
import com.rbn.qtsettings.QuickTileSettingsApplication

class DdnsJob : JobService() {
    private val jobs = mutableMapOf<Int, TransferGuard>()
    private val manager get() = (application as QuickTileSettingsApplication).ddns

    override fun onStartJob(params: JobParameters): Boolean {
        val guard = TransferGuard()
        jobs.put(params.jobId, guard)?.let(manager::cancel)
        Thread({
            val result = runCatching { manager.run(guard) }
            Handler(mainLooper).post {
                if (jobs[params.jobId] === guard) {
                    jobs.remove(params.jobId)
                    if (result.isFailure) manager.cancel(guard)
                    jobFinished(params, result.isFailure && manager.state.value.enabled)
                }
            }
        }, "ddns-update").start()
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        jobs.remove(params.jobId)?.let(manager::cancel)
        return manager.state.value.enabled
    }
}
