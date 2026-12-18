package com.rbn.qtsettings.receivers

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.rbn.qtsettings.app.AppStores
import com.rbn.qtsettings.services.NetworkMonitoringService
import com.rbn.qtsettings.services.VpnMonitoringService
import com.rbn.qtsettings.utils.Constants.BACKGROUND_DETECTION

class BootCompletedReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return

        runCatching { com.rbn.qtsettings.platform.dns.SparkleBridge.resumeAfterBoot(context) }
        val preferences = AppStores.getInstance(context).automation

        if (
            preferences.isVpnDetectionEnabled() &&
            preferences.getVpnDetectionMode() == BACKGROUND_DETECTION
        ) {
            VpnMonitoringService.startService(context)
        }

        if (
            preferences.isNetworkTypeDetectionEnabled() &&
            preferences.getNetworkTypeDetectionMode() == BACKGROUND_DETECTION
        ) {
            NetworkMonitoringService.startService(context)
        }
        val pending = goAsync()
        Thread({
            try {
                val app = context.applicationContext as? com.rbn.qtsettings.QuickTileSettingsApplication
                runCatching { app?.ddns?.resume(immediate = true) }
            } finally { pending?.finish() }
        }, "ddns-boot").start()
    }
}
