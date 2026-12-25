package com.rbn.qtsettings.platform.automation

import android.content.Context
import android.net.VpnService
import android.util.Log
import cc.skysparkle.sparkledns.Prefs
import com.rbn.qtsettings.data.DetectedNetworkState
import com.rbn.qtsettings.data.PrivateDnsTarget
import com.rbn.qtsettings.feature.automation.data.readSettings
import com.rbn.qtsettings.feature.automation.data.toAutomationNetwork
import com.rbn.qtsettings.feature.automation.domain.AutomationPolicy
import com.rbn.qtsettings.feature.automation.domain.AutomationSettingsSource
import com.rbn.qtsettings.feature.automation.domain.NetworkDnsChoice
import com.rbn.qtsettings.feature.dns.data.toPersisted
import com.rbn.qtsettings.platform.dns.AndroidDnsSystemGateway
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
import com.rbn.qtsettings.utils.Constants
import java.util.concurrent.atomic.AtomicLong
import com.rbn.qtsettings.utils.Constants.DNS_MODE_DOH

object NetworkDnsAutomation {
    private const val TAG = "NetworkDnsAutomation"
    private val generation = AtomicLong()

    fun resolveTarget(settings: AutomationSettingsSource, networkState: DetectedNetworkState): PrivateDnsTarget? {
        return when (val choice = AutomationPolicy.networkChoice(settings.readSettings(), networkState.toAutomationNetwork())) {
            is NetworkDnsChoice.Native -> choice.target.toPersisted()
            is NetworkDnsChoice.Doh -> PrivateDnsTarget(DNS_MODE_DOH, choice.profileId)
            null -> null
        }
    }

    @Synchronized fun apply(context: Context, settings: AutomationSettingsSource, networkState: DetectedNetworkState): Boolean {
        val token = generation.incrementAndGet()
        val target = resolveTarget(settings, networkState) ?: return false
        val config = Prefs(context)
        val aliasProfileId = if (target.mode == Constants.DNS_MODE_ON)
            com.rbn.qtsettings.app.AppStores.getInstance(context).dns.getAllDnsHostnamesBlocking()
                .firstOrNull { it.nativeAlias == target.hostname && it.nativeAlias != null }?.dohProfileId else null
        val isDoh = target.mode == DNS_MODE_DOH || aliasProfileId != null
        val selection = if (isDoh) {
            val profile = config.dohProfiles().firstOrNull { it.id == (aliasProfileId ?: target.hostname) }
            if (profile == null || VpnService.prepare(context) != null) {
                Log.w(TAG, "Requested DoH profile or VPN permission unavailable; DNS unchanged")
                return false
            }
            DnsTarget.Hostname(profile.url, profile.id)
        } else when (target.mode) {
            Constants.DNS_MODE_OFF -> DnsTarget.Off
            Constants.DNS_MODE_AUTO -> DnsTarget.Automatic
            Constants.DNS_MODE_ON -> DnsTarget.Hostname(target.hostname?.takeIf { it.isNotBlank() } ?: return false)
            else -> return false
        }

        // All selections now share the gateway's cancellation generation.
        // In particular Off/Auto commits synchronously; do not queue an old
        // Off action after the prior VPN has disappeared and a user has started
        // a different provider. Deferred provider-to-provider switches also
        // re-check the currently applicable rule before committing.
        return AndroidDnsSystemGateway(context).applyAutomated(selection) {
            generation.get() == token && settings.isNetworkTypeDetectionEnabled() &&
                resolveTarget(settings, NetworkTypeDetectionUtils.getCurrentNetworkState(
                    context, settings.areWifiNetworkRulesEnabled())) == target
        }
    }
}
