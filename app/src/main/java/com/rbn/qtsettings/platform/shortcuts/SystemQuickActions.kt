package com.rbn.qtsettings.platform.shortcuts

import android.content.Context
import android.net.VpnService
import android.net.Network
import android.os.SystemClock
import android.util.Log
import com.rbn.qtsettings.platform.automation.VpnReleaseGate
import cc.skysparkle.sparkledns.Blocklist
import cc.skysparkle.sparkledns.DnsTransport
import cc.skysparkle.sparkledns.DohVpnService
import cc.skysparkle.sparkledns.Prefs
import cc.skysparkle.sparkledns.isDot
import cc.skysparkle.sparkledns.ResolverCatalog
import com.rbn.qtsettings.platform.automation.VpnDetectionUtils
import com.rbn.qtsettings.platform.dns.SparkleBridge
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import com.rbn.qtsettings.feature.dns.data.toPersisted
import com.rbn.qtsettings.feature.dns.domain.DnsActionResult
import com.rbn.qtsettings.feature.dns.domain.DnsActions
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
import com.rbn.qtsettings.feature.usb.domain.UsbActionResult
import com.rbn.qtsettings.feature.usb.domain.UsbActions
import com.rbn.qtsettings.platform.dns.AndroidDnsSystemGateway
import com.rbn.qtsettings.platform.usb.AndroidUsbSystemGateway
import com.rbn.qtsettings.utils.Constants.DNS_MODE_AUTO
import com.rbn.qtsettings.utils.Constants.DNS_MODE_OFF

enum class SystemQuickActionResult {
    SUCCESS,
    PERMISSION_MISSING,
    DEVELOPER_OPTIONS_DISABLED,
    UNSUPPORTED_WITHOUT_DEVELOPER_OPTIONS,
    INVALID_DNS_HOSTNAME,
    FAILED
}

/** Executes privileged actions initiated directly from the app UI. */
object SystemQuickActions {
    private val transportSwitchMutex = Mutex()
    private fun dnsActions(context: Context) = DnsActions(AndroidDnsSystemGateway(context))

    fun setActiveDns(context: Context, hostname: String): SystemQuickActionResult =
        dnsActions(context).set(DnsTarget.Hostname(hostname)).toQuickActionResult()

    /**
     * Switch through the existing native DNS gateway and VPN recovery path.
     * DoH needs the VPN; DoT keeps the user's existing filter switch state.
     */
    internal suspend fun setActiveDnsTransport(
        context: Context, hostname: String, transport: DnsTransport,
        allowInitialStart: Boolean = true, stillCurrent: () -> Boolean = { true }
    ): SystemQuickActionResult = transportSwitchMutex.withLock {
        if (allowInitialStart) AndroidDnsSystemGateway.cancelPendingSelection()
        switchTransport(context, hostname, transport, allowInitialStart, stillCurrent)
    }

    private suspend fun switchTransport(
        context: Context, hostname: String, transport: DnsTransport,
        allowInitialStart: Boolean, stillCurrent: () -> Boolean
    ): SystemQuickActionResult {
        fun fail(stage: String): SystemQuickActionResult {
            // Fixed categories only: no hostname, URL, profile ID or network address.
            Log.w("QtDnsSwitch", "stage=$stage transport=$transport")
            return SystemQuickActionResult.FAILED
        }
        val actions = dnsActions(context)
        if (!stillCurrent()) return fail("superseded")
        if (!actions.hasPermission()) return SystemQuickActionResult.PERMISSION_MISSING
        val prefs = Prefs(context)
        val candidate = when (transport) {
            DnsTransport.DOT -> ResolverCatalog.dot(hostname)
            DnsTransport.DOH -> prefs.httpsProvider(hostname)
        } ?: return SystemQuickActionResult.INVALID_DNS_HOSTNAME
        val useVpn = transport == DnsTransport.DOH || SparkleBridge.enabled(context)
        if (useVpn && (VpnService.prepare(context) != null || VpnDetectionUtils.isVpnActive(context)))
            return fail("vpn-permission-or-foreign-vpn")

        // A named, already confirmed compatibility-mode VPN does not need
        // a new Android interface when only its encrypted resolver changes.
        val candidateId = if (useVpn) SparkleBridge.liveSwitchCandidateId(context) else null
        val liveId = if (candidateId != null) withTimeoutOrNull(30_000L) {
            while (stillCurrent() && SparkleBridge.liveSwitchCandidateId(context) == candidateId) {
                SparkleBridge.liveSwitchId(context)?.let { return@withTimeoutOrNull it }
                delay(100)
            }
            null
        } else null
        if (candidateId != null && liveId == null) return fail("live-session-not-confirmed")
        if (liveId != null) {
            if (prefs.selectedDohId() == null && actions.read() == DnsTarget.Hostname(hostname) &&
                DohVpnService.active.value?.url == candidate.url && prefs.transportChoice(hostname) == transport)
                return SystemQuickActionResult.SUCCESS
            val result = DohVpnService.switchLiveResolver(liveId, candidate) {
                synchronized(SparkleBridge) {
                    if (!stillCurrent()) false else {
                        val committed = SparkleBridge.commitLiveSwitch(context, liveId, hostname, transport, candidate.url)
                        if (committed && allowInitialStart)
                            runCatching { com.rbn.qtsettings.platform.revert.AutoRevertCoordinator.invalidateDnsAutoRevert(context) }
                        committed
                    }
                }
            }
            // An eligible live switch must not fall through to a TUN restart
            // when the new upstream or route is unavailable.
            if (result != cc.skysparkle.sparkledns.LiveResolverSwitch.COMMITTED)
                return fail("live-switch-" + result.name.lowercase())
            val confirmed = withTimeoutOrNull(30_000L) {
                while (SparkleBridge.activeRequestId(context) == liveId) {
                    if (DohVpnService.active.value?.url == candidate.url) return@withTimeoutOrNull true
                    delay(100)
                }
                false
            } == true
            return if (confirmed) SystemQuickActionResult.SUCCESS else fail("live-route-confirmation")
        }

        if (!allowInitialStart) return fail("live-session-no-longer-current")
        var switchToken: Long? = null
        try {
            // Complete the previous VPN teardown before changing its resolver
            // preferences. Suppress the old provider's independent native probe
            // only while a replacement is being intentionally prepared.
            if (DohVpnService.startingOrActive || SparkleBridge.requestId(context) != null) {
                if (prefs.selectedDohId() == null && actions.read() == DnsTarget.Hostname(hostname) &&
                    DohVpnService.active.value?.url == candidate.url && prefs.transportChoice(hostname) == transport) {
                    return SystemQuickActionResult.SUCCESS
                }
                if (useVpn) switchToken = SparkleBridge.beginTransportSwitch(context)
                if (!SparkleBridge.stop(context)) return fail("stop")
                val release = VpnReleaseGate<Network>()
                val stopped = withTimeoutOrNull(30_000L) {
                    while (true) {
                        if (SparkleBridge.restoreFailed.value) return@withTimeoutOrNull false
                        val pending = DohVpnService.startingOrActive || SparkleBridge.requestId(context) != null
                        if (!useVpn && !pending && !VpnDetectionUtils.isVpnActive(context)) break
                        val physical = if (pending) null else VpnDetectionUtils.releasedPhysicalDefault(context)
                        if (release.observe(physical, SystemClock.elapsedRealtime())) break
                        delay(100)
                    }
                    true
                } == true
                if (!stopped || SparkleBridge.restoreFailed.value) return fail("release-or-native-restore")
                Log.i("QtRoute", "stage=switch-release-ready transport=$transport")
            }
            if (switchToken?.let { !SparkleBridge.transportSwitchCurrent(it) } == true)
                return fail("superseded")
            if (!prefs.chooseHostnameTransport(hostname, transport)) return fail("save-transport")
            if (transport == DnsTransport.DOH) {
                SparkleBridge.setEnabled(context, true)
                Blocklist.setEnabled(context, true)
            }
            val result = setActiveDns(context, hostname)
            if (result != SystemQuickActionResult.SUCCESS) {
                Log.w("QtDnsSwitch", "stage=apply-provider transport=$transport result=$result")
                return result
            }
            if (!useVpn) return result
            // A queued service start is not a confirmed encrypted connection.
            // Never mistake a different request for this switch's successful route.
            val expectedId = SparkleBridge.activeRequestId(context) ?: return fail("missing-request")
            val confirmed = withTimeoutOrNull(30_000L) {
                while (true) {
                    if (SparkleBridge.activeRequestId(context) != expectedId) return@withTimeoutOrNull false
                    if (DohVpnService.active.value?.url == candidate.url) return@withTimeoutOrNull true
                    delay(100)
                }
                @Suppress("UNREACHABLE_CODE")
                false
            } == true
            return if (confirmed) SystemQuickActionResult.SUCCESS else fail("route-confirmation")
        } finally {
            switchToken?.let { SparkleBridge.finishTransportSwitch(context, it) }
        }
    }

    internal suspend fun setActiveProvider(context: Context, target: DnsTarget.Hostname, predefined: Boolean = false): SystemQuickActionResult {
        val prefs = Prefs(context)
        if (target.dohProfileId != null) {
            val profile = prefs.dohProfiles().firstOrNull { it.id == target.dohProfileId }
                ?: return SystemQuickActionResult.INVALID_DNS_HOSTNAME
            val result = dnsActions(context).set(target).toQuickActionResult()
            if (result != SystemQuickActionResult.SUCCESS) return result
            return if (withTimeoutOrNull(30_000L) {
                while (DohVpnService.active.value?.url != profile.url || prefs.selectedDohId() != profile.id) delay(100)
                true
            } == true) SystemQuickActionResult.SUCCESS else SystemQuickActionResult.FAILED
        }
        if (SparkleBridge.liveSwitchCandidateId(context) != null) {
            val expected = prefs.provider(target.value) ?: return SystemQuickActionResult.FAILED
            return setActiveDnsTransport(context, target.value,
                if (expected.isDot) DnsTransport.DOT else DnsTransport.DOH)
        }
        // A custom provider keeps its saved protocol. Predefined entries keep the original native
        // DNS / optional filter path, rather than exposing separate transport actions.
        if (!predefined && prefs.transportChoice(target.value) == DnsTransport.DOH)
            return setActiveDnsTransport(context, target.value, DnsTransport.DOH)
        val result = dnsActions(context).set(target).toQuickActionResult()
        if (result != SystemQuickActionResult.SUCCESS) return result
        // Confirm the actual filter resolver when filtering was enabled.
        if (!SparkleBridge.enabled(context)) return result
        val expected = prefs.provider(target.value) ?: return SystemQuickActionResult.FAILED
        return if (withTimeoutOrNull(30_000L) {
            while (DohVpnService.active.value?.url != expected.url || prefs.selectedDohId() != null) delay(100)
            true
        } == true) SystemQuickActionResult.SUCCESS else SystemQuickActionResult.FAILED
    }

    fun setDnsMode(context: Context, mode: String): SystemQuickActionResult {
        val actions = dnsActions(context)
        if (!actions.hasPermission()) return SystemQuickActionResult.PERMISSION_MISSING
        val target = when (mode) {
            DNS_MODE_OFF -> DnsTarget.Off
            DNS_MODE_AUTO -> DnsTarget.Automatic
            else -> return SystemQuickActionResult.FAILED
        }
        return actions.set(target).toQuickActionResult()
    }

    fun setUsbDebuggingEnabled(
        context: Context,
        enabled: Boolean,
        toggleDeveloperOptions: Boolean,
        toggleWirelessDebugging: Boolean,
        allowWithoutDeveloperOptions: Boolean = false
    ): SystemQuickActionResult {
        return UsbActions(
            AndroidUsbSystemGateway(context)
        ).set(
            enabled = enabled,
            toggleDeveloperOptions = toggleDeveloperOptions,
            toggleWireless = toggleWirelessDebugging,
            allowWithoutDeveloperOptions = allowWithoutDeveloperOptions
        ).toQuickActionResult()
    }

    fun getActiveDnsHostname(context: Context): String? =
        (dnsActions(context).read() as? DnsTarget.Hostname)?.value

    fun getActiveDnsMode(context: Context): String? = dnsActions(context).read()?.toPersisted()?.mode

    fun isUsbDebuggingEnabled(context: Context): Boolean = runCatching {
        AndroidUsbSystemGateway(context).read().active
    }.getOrDefault(false)
}

private fun UsbActionResult.toQuickActionResult(): SystemQuickActionResult = when (this) {
    UsbActionResult.Success -> SystemQuickActionResult.SUCCESS
    UsbActionResult.PermissionMissing -> SystemQuickActionResult.PERMISSION_MISSING
    UsbActionResult.DeveloperOptionsDisabled -> SystemQuickActionResult.DEVELOPER_OPTIONS_DISABLED
    UsbActionResult.UnsupportedWithoutDeveloperOptions -> SystemQuickActionResult.UNSUPPORTED_WITHOUT_DEVELOPER_OPTIONS
    else -> SystemQuickActionResult.FAILED
}

private fun DnsActionResult.toQuickActionResult(): SystemQuickActionResult = when (this) {
    DnsActionResult.Success -> SystemQuickActionResult.SUCCESS
    DnsActionResult.PermissionMissing -> SystemQuickActionResult.PERMISSION_MISSING
    DnsActionResult.InvalidHostname -> SystemQuickActionResult.INVALID_DNS_HOSTNAME
    else -> SystemQuickActionResult.FAILED
}
