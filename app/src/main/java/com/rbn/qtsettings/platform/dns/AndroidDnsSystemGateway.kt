package com.rbn.qtsettings.platform.dns

import android.content.Context
import android.net.Network
import android.os.SystemClock
import com.rbn.qtsettings.platform.automation.VpnDetectionUtils
import com.rbn.qtsettings.platform.automation.VpnReleaseGate
import android.provider.Settings
import cc.skysparkle.sparkledns.DnsTransport
import cc.skysparkle.sparkledns.isDot
import com.rbn.qtsettings.platform.shortcuts.SystemQuickActions
import com.rbn.qtsettings.platform.shortcuts.SystemQuickActionResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import com.rbn.qtsettings.data.PrivateDnsTarget
import com.rbn.qtsettings.feature.dns.data.toDomain
import com.rbn.qtsettings.feature.dns.data.toPersisted
import com.rbn.qtsettings.feature.dns.domain.DnsSystemGateway
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
import com.rbn.qtsettings.platform.revert.AutoRevertCoordinator
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_MODE
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_SPECIFIER
import com.rbn.qtsettings.platform.permissions.PermissionUtils

class AndroidDnsSystemGateway(context: Context) : DnsSystemGateway {
    private val context = context.applicationContext
    private val resolver = this.context.contentResolver
    override fun hasPermission() = PermissionUtils.hasWriteSecureSettingsPermission(context)
    override fun read(): DnsTarget? {
        val prefs = cc.skysparkle.sparkledns.Prefs(context)
        val active = cc.skysparkle.sparkledns.DohVpnService.active.value
        prefs.dohProfiles().firstOrNull { it.id == prefs.selectedDohId() && it.url == active?.url }?.let {
            return DnsTarget.Hostname(it.url, it.id)
        }
        if (!SparkleBridge.keepStrict(context) && SparkleBridge.owns(context) && Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == "off") {
            Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
                ?.takeIf { it.isNotBlank() }?.let { return DnsTarget.Hostname(it) }
        }
        val mode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE) ?: return null
        return PrivateDnsTarget(mode, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)).toDomain()
            ?.takeUnless { it is DnsTarget.Hostname && it.value.isBlank() }
    }
    override fun apply(target: DnsTarget): Boolean = applySelection(target)

    /** Network automation uses the same generation and release transaction as
     * manual actions. Revalidate its rule before committing a deferred switch. */
    internal fun applyAutomated(target: DnsTarget, stillCurrent: () -> Boolean): Boolean =
        applySelection(target, stillCurrent)

    private fun applySelection(target: DnsTarget, stillCurrent: () -> Boolean = { true }): Boolean = synchronized(SparkleBridge) {
        val prefs = cc.skysparkle.sparkledns.Prefs(context)
        val profileId = (target as? DnsTarget.Hostname)?.dohProfileId
        if (profileId != null) {
            val profile = prefs.dohProfiles().firstOrNull { it.id == profileId } ?: return false
            if (android.net.VpnService.prepare(context) != null ||
                com.rbn.qtsettings.platform.automation.VpnDetectionUtils.isVpnActive(context)) return false
            // A visible old resolver is not an active selection if its stop is pending.
            if (SparkleBridge.independentRequestMatches(context, profileId, profile.url)) {
                ++switchGeneration
                return true
            }
        }
        val hostTarget = (target as? DnsTarget.Hostname)?.takeIf { it.dohProfileId == null }
        val customDoh = hostTarget != null && prefs.transportChoice(hostTarget.value) == cc.skysparkle.sparkledns.DnsTransport.DOH &&
            com.rbn.qtsettings.data.DnsHostnamePolicy.defaultHostnames().none { it.hostname == hostTarget.value }
        if (customDoh && (android.net.VpnService.prepare(context) != null ||
            com.rbn.qtsettings.platform.automation.VpnDetectionUtils.isVpnActive(context))) return false
        val token = ++switchGeneration
        // Normal named selections from the app, tile and automation use the
        // same resolver-only transaction as explicit transport shortcuts.
        if (hostTarget != null && SparkleBridge.liveSwitchCandidateId(context) != null) {
            val provider = prefs.provider(hostTarget.value) ?: return false
            val transport = if (provider.isDot) DnsTransport.DOT else DnsTransport.DOH
            switchScope.launch {
                val result = SystemQuickActions.setActiveDnsTransport(context, hostTarget.value, transport,
                    allowInitialStart = false, stillCurrent = { token == switchGeneration && stillCurrent() })
                if (token == switchGeneration && stillCurrent() && result != SystemQuickActionResult.SUCCESS) {
                    android.util.Log.w("QtDnsSwitch", "stage=gateway-live-switch-failed transport=$transport")
                    android.widget.Toast.makeText(context, com.rbn.qtsettings.R.string.toast_error_saving_settings,
                        android.widget.Toast.LENGTH_SHORT).show()
                }
            }
            return true
        }
        // Off/Auto are explicit native selections, not another VPN resolver.
        // Commit them synchronously and discard the old recovery ownership so a
        // delayed VPN-release callback cannot restore the borrowed hostname.
        // Only provider-to-provider switches need to wait for the TUN to close.
        if (target is DnsTarget.Hostname && (profileId != null || prefs.selectedDohId() != null) &&
            (cc.skysparkle.sparkledns.DohVpnService.startingOrActive || SparkleBridge.requestId(context) != null)) {
            if (!SparkleBridge.stop(context)) return false
            val release = VpnReleaseGate<Network>()
            handler.postDelayed({ finishSwitch(target, token, 0, release, stillCurrent) }, 100)
            return true
        }
        applyResolved(target)
    }

    private fun finishSwitch(target: DnsTarget, token: Long, attempt: Int, release: VpnReleaseGate<Network>,
        stillCurrent: () -> Boolean): Unit = synchronized(SparkleBridge) {
        if (token != switchGeneration || !stillCurrent() || attempt >= 300 ||
            SparkleBridge.restoreFailed.value || !hasPermission()) return@synchronized
        if ((target as? DnsTarget.Hostname)?.dohProfileId != null && !SparkleBridge.enabled(context)) return@synchronized
        // TUN closure is asynchronous in ConnectivityService. Do not commit the
        // next selection while Android still reports the old VPN as its default.
        // The same bounded generation-checked wait also prevents starting over
        // an unrelated VPN; the user's newer selection always cancels this wait.
        val pending = cc.skysparkle.sparkledns.DohVpnService.startingOrActive || SparkleBridge.requestId(context) != null
        val hostTarget = target as? DnsTarget.Hostname
        val willStartVpn = hostTarget?.dohProfileId != null ||
            (hostTarget != null && SparkleBridge.enabled(context) &&
                cc.skysparkle.sparkledns.Prefs(context).filterProvider(hostTarget.value) != null)
        val released = if (willStartVpn) {
            val physical = if (pending) null else VpnDetectionUtils.releasedPhysicalDefault(context)
            release.observe(physical, SystemClock.elapsedRealtime())
        } else !pending && !VpnDetectionUtils.isVpnActive(context)
        if (!released) {
            handler.postDelayed({ finishSwitch(target, token, attempt + 1, release, stillCurrent) }, 100)
        } else applyResolved(target)
        Unit
    }

    private fun applyResolved(target: DnsTarget): Boolean {
        val prefs = cc.skysparkle.sparkledns.Prefs(context)
        val profileId = (target as? DnsTarget.Hostname)?.dohProfileId
        if (profileId != null) {
            if (android.net.VpnService.prepare(context) != null || !prefs.chooseDohProfile(profileId)) return false
            SparkleBridge.setEnabled(context, true)
            cc.skysparkle.sparkledns.Blocklist.setEnabled(context, true)
            return SparkleBridge.startIndependent(context)
        }
        if (prefs.selectedDohId() != null && !prefs.chooseDohProfile(null)) return false
        val previousMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val previousHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        val hostname = (target as? DnsTarget.Hostname)?.value
        if (hostname != null && prefs.transportChoice(hostname) == cc.skysparkle.sparkledns.DnsTransport.DOH &&
            com.rbn.qtsettings.data.DnsHostnamePolicy.defaultHostnames().none { it.hostname == hostname }) {
            if (android.net.VpnService.prepare(context) != null || prefs.httpsProvider(hostname) == null) return false
            SparkleBridge.setEnabled(context, true)
            cc.skysparkle.sparkledns.Blocklist.setEnabled(context, true)
        }
        val provider = if (SparkleBridge.enabled(context)) hostname?.let(cc.skysparkle.sparkledns.Prefs(context)::filterProvider) else null
        if (hostname != null && provider != null && previousHost == hostname && SparkleBridge.owns(context) && previousMode == "off" && !SparkleBridge.keepStrict(context)) {
            return SparkleBridge.start(context, hostname)
        }
        val persisted = target.toPersisted()
        // When Android DNS is already Off and this selection will be handled
        // by the filter VPN in compatibility mode, do not briefly turn strict
        // Private DNS on and immediately turn it off again. Android can keep
        // attempting strict validation on the newly created VPN after that
        // toggle, trapping the local DNS route in a failing validation state.
        // Persist the selected fallback hostname; SparkleBridge owns and
        // restores it on stop, and arms the recovery lease before route readiness.
        val preserveOffForFilteredStart = hostname != null && provider != null &&
            previousMode == "off" && !SparkleBridge.keepStrict(context) &&
            !cc.skysparkle.sparkledns.DohVpnService.startingOrActive &&
            SparkleBridge.requestId(context) == null
        val success = runCatching {
            (target !is DnsTarget.Hostname || Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, persisted.hostname)) &&
                (if (preserveOffForFilteredStart) Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == "off"
                else Settings.Global.putString(resolver, PRIVATE_DNS_MODE, persisted.mode))
        }.getOrDefault(false)
        if (!success) {
            val hostRestored = runCatching { Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, previousHost) }.getOrDefault(false)
            val modeRestored = runCatching { Settings.Global.putString(resolver, PRIVATE_DNS_MODE, previousMode) }.getOrDefault(false)
            if (!hostRestored || !modeRestored) invalidateRevert()
        }
        if (!success) return false
        hostname?.let { cc.skysparkle.sparkledns.Prefs(context).select(it) }
        if (hostname != null && provider != null) {
            val started = SparkleBridge.start(context, hostname)
            // If no request was accepted and the selected mode is still Off,
            // do not leave a half-written hostname. If recovery already selected
            // strict DNS, preserve that valid fallback instead.
            if (!started && preserveOffForFilteredStart &&
                SparkleBridge.requestId(context) == null &&
                !cc.skysparkle.sparkledns.DohVpnService.startingOrActive &&
                Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == "off" &&
                Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER) == hostname) {
                val rolledBack = runCatching {
                    Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, previousHost)
                }.getOrDefault(false)
                if (!rolledBack) invalidateRevert()
            }
            return started
        }
        // The user explicitly chose the new native target. A late stop must not override it.
        return SparkleBridge.stop(context, nativeApplied = true)
    }
    companion object {
        private val handler by lazy { android.os.Handler(android.os.Looper.getMainLooper()) }
        private val switchScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        @Volatile private var switchGeneration = 0L

        // Explicit transport actions can switch a live resolver without invoking
        // apply(); still invalidate any older deferred gateway/automation action.
        internal fun cancelPendingSelection() = synchronized(SparkleBridge) { ++switchGeneration }
    }
    override fun generation() = AutoRevertCoordinator.dnsGeneration(context)
    override fun invalidateRevert() = AutoRevertCoordinator.invalidateDnsAutoRevert(context)
}
