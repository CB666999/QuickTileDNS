package com.rbn.qtsettings.platform.automation

import android.content.Context
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.util.Log
import cc.skysparkle.sparkledns.DohVpnService
import cc.skysparkle.sparkledns.Prefs
import com.rbn.qtsettings.data.DetectedNetworkState
import com.rbn.qtsettings.data.PrivateDnsTarget
import com.rbn.qtsettings.feature.automation.data.readSettings
import com.rbn.qtsettings.feature.automation.data.toAutomationNetwork
import com.rbn.qtsettings.feature.automation.domain.AutomationPolicy
import com.rbn.qtsettings.feature.automation.domain.AutomationSettingsSource
import com.rbn.qtsettings.feature.automation.domain.NetworkDnsChoice
import com.rbn.qtsettings.feature.dns.data.toPersisted
import com.rbn.qtsettings.platform.dns.SparkleBridge
import com.rbn.qtsettings.utils.Constants.DNS_MODE_DOH

object NetworkDnsAutomation {
    private const val TAG = "NetworkDnsAutomation"
    private val handler by lazy { Handler(Looper.getMainLooper()) }
    private var generation = 0L

    fun resolveTarget(settings: AutomationSettingsSource, networkState: DetectedNetworkState): PrivateDnsTarget? {
        return when (val choice = AutomationPolicy.networkChoice(settings.readSettings(), networkState.toAutomationNetwork())) {
            is NetworkDnsChoice.Native -> choice.target.toPersisted()
            is NetworkDnsChoice.Doh -> PrivateDnsTarget(DNS_MODE_DOH, choice.profileId)
            null -> null
        }
    }

    @Synchronized fun apply(context: Context, settings: AutomationSettingsSource, networkState: DetectedNetworkState): Boolean {
        val token = ++generation
        val target = resolveTarget(settings, networkState) ?: return false
        return applyTarget(context.applicationContext, settings, networkState, target, token, 0)
    }

    @Synchronized private fun applyTarget(context: Context, settings: AutomationSettingsSource,
        networkState: DetectedNetworkState, target: PrivateDnsTarget, token: Long, attempt: Int): Boolean {
        if (token != generation || attempt > 40 || resolveTarget(settings, networkState) != target) return false
        if (attempt > 0) {
            if (!settings.isNetworkTypeDetectionEnabled()) return false
            val detected = NetworkTypeDetectionUtils.getCurrentNetworkState(context, settings.areWifiNetworkRulesEnabled())
            if (resolveTarget(settings, detected) != target) return false
        }
        val config = Prefs(context)
        val aliasProfileId = if (target.mode == com.rbn.qtsettings.utils.Constants.DNS_MODE_ON)
            com.rbn.qtsettings.app.AppStores.getInstance(context).dns.getAllDnsHostnamesBlocking()
                .firstOrNull { it.nativeAlias == target.hostname && it.nativeAlias != null }?.dohProfileId else null
        val isDoh = target.mode == DNS_MODE_DOH || aliasProfileId != null
        val profile = if (isDoh) config.dohProfiles().firstOrNull { it.id == (aliasProfileId ?: target.hostname) } else null
        if (isDoh && (profile == null || VpnService.prepare(context) != null)) {
            Log.w(TAG, "Requested DoH profile or VPN permission unavailable; DNS unchanged")
            return false
        }
        if (isDoh && VpnDetectionUtils.isVpnActive(context)) {
            // During a deferred switch Android may still report our just-closed
            // interface as active. Do not lose the requested provider on that race.
            // A fresh automation request must never replace a foreign VPN.
            if (attempt == 0) return false
            handler.postDelayed({ applyTarget(context, settings, networkState, target, token, attempt + 1) }, 250)
            return true
        }
        if (profile != null && SparkleBridge.independentRequestMatches(context, profile.id, profile.url)) return true
        // Changing a running resolver requires closing its session before selecting another.
        // Never start a second VPN or write a DoH identifier into Android's hostname setting.
        val replacingIndependent = config.selectedDohId() != null
        if ((isDoh || replacingIndependent) &&
            (DohVpnService.startingOrActive || SparkleBridge.requestId(context) != null)) {
            if (attempt == 0 && !SparkleBridge.stop(context)) return false
            handler.postDelayed({ applyTarget(context, settings, networkState, target, token, attempt + 1) }, 250)
            return true
        }
        if (isDoh) {
            if (!config.chooseDohProfile(profile!!.id)) return false
            SparkleBridge.setEnabled(context, true)
            return SparkleBridge.startIndependent(context)
        }
        if (replacingIndependent && !config.chooseDohProfile(null)) return false
        return NetworkTypeDetectionUtils.setPrivateDnsForNetworkType(context, networkState.networkType, target.mode, target.hostname)
    }
}
