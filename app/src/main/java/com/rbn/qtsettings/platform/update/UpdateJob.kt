package com.rbn.qtsettings.platform.update

import android.app.job.JobParameters
import android.app.job.JobService
import android.os.Handler
import cc.skysparkle.sparkledns.TransferGuard

class UpdateJob : JobService() {
    private var current: TransferGuard? = null
    override fun onStartJob(params: JobParameters): Boolean {
        val guard = TransferGuard()
        current = guard
        Thread({
            val updates = AppUpdates(applicationContext)
            if (updates.weekly && updates.configured) {
                runCatching { updates.checkNow(guard, true) }
            }
            Handler(mainLooper).post {
                if (current === guard) {
                    current = null
                    jobFinished(params, false)
                }
            }
        }, "quicktile-release").start()
        return true
    }
    override fun onStopJob(params: JobParameters): Boolean {
        current?.cancel()
        current = null
        return true
    }
}
