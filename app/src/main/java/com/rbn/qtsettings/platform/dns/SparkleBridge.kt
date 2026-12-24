package com.rbn.qtsettings.platform.dns

import android.content.Context
import androidx.core.content.edit
import cc.skysparkle.sparkledns.commitChecked
import android.content.Intent
import android.net.VpnService
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.Network
import android.os.CancellationSignal
import java.net.InetAddress
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import cc.skysparkle.sparkledns.DohVpnService
import cc.skysparkle.sparkledns.Prefs
import com.rbn.qtsettings.platform.automation.VpnDetectionUtils
import com.rbn.qtsettings.utils.Constants.DNS_MODE_OFF
import com.rbn.qtsettings.utils.Constants.DNS_MODE_ON
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_MODE
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_SPECIFIER

internal object SparkleBridge {
    val restoreFailed = kotlinx.coroutines.flow.MutableStateFlow(false)
    // Guard late VPN-ready/reconnect callbacks while an explicit stop is queued.
    private var stopRequested = false
    private var pendingStopLease: Pair<String?, Boolean>? = null
    private val revalidationHandler by lazy { Handler(Looper.getMainLooper()) }
    private var nativeRevalidation: Runnable? = null
    private var nativeNetworkObserver: Pair<ConnectivityManager, ConnectivityManager.NetworkCallback>? = null
    private var transportSwitchGeneration = 0L
    private var transportSwitch: Pair<Long, String?>? = null
    private var nativeRecoveryAttempt: NativeRecoveryAttempt? = null

    private class NativeRecoveryAttempt(val network: Network) {
        val evidence = NativeProbeEvidence()
        var signal: CancellationSignal? = null
        var direct: NativeDotProbe? = null
        var nativeTimeout: Runnable? = null
        var directTimeout: Runnable? = null
    }

    fun resumeAfterBoot(context: Context) {
        if (!Prefs(context).boot) return
        resumeSaved(context, launch = true)
    }

    /**
     * Android started the VPN as "Always-on VPN" (boot, crash, update). Record a
     * request from the saved configuration without starting the service again;
     * the calling service opens the tunnel itself. False keeps it closed.
     */
    fun claimAlwaysOn(context: Context): Boolean = resumeSaved(context, launch = false)

    private fun resumeSaved(context: Context, launch: Boolean): Boolean {
        val config = Prefs(context)
        if (!enabled(context)) return false
        if (config.selectedDohId() != null) return startIndependent(context, launch)
        if (mode(context) != DNS_MODE_ON) return false
        val name = host(context) ?: return false
        if (Prefs(context).provider(name) == null) return false
        if (android.net.VpnService.prepare(context) != null || VpnDetectionUtils.isVpnActive(context)) return false
        return start(context, name, launch)
    }

    fun profile(host: String) = cc.skysparkle.sparkledns.ResolverCatalog.profile(host)

    @Synchronized fun syncProfile(context: Context) {
        val target = (AndroidDnsSystemGateway(context).read() as? com.rbn.qtsettings.feature.dns.domain.DnsTarget.Hostname)?.takeIf { it.dohProfileId == null }
        target?.let { Prefs(context).select(it.value) }
    }

    private fun prefs(context: Context) = context.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE)
    fun enabled(context: Context) = prefs(context).getBoolean("enabled", false)
    fun setEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit { putBoolean("enabled", enabled) }
    }

    private fun mode(context: Context) = Settings.Global.getString(context.contentResolver, PRIVATE_DNS_MODE)
    private fun host(context: Context) = Settings.Global.getString(context.contentResolver, PRIVATE_DNS_SPECIFIER)
    private fun requested(context: Context) = prefs(context).getString("requested", null)
    // A standalone session starting with native DNS Off/Automatic borrows no
    // hostname or mode. Never restore an unrelated, previously saved hostname.
    private fun standaloneMode(context: Context) = prefs(context).getString("standaloneMode", null)
    private fun currentNonStrictMode(context: Context) = mode(context) ?: "opportunistic"
    private fun standaloneStillSelected(context: Context) =
        standaloneMode(context)?.let { it == currentNonStrictMode(context) } == true

    fun canReconnect(context: Context) = owns(context) || standaloneStillSelected(context)
    // Read the previous session mode only to restore a borrowed setting safely.
    fun keepStrict(context: Context) = prefs(context).getBoolean("keepStrict", false)

    @Synchronized fun recoverAtLaunch(context: Context): Boolean {
        val store = prefs(context)
        if (!restore(context, forget = false)) return false
        if (store.contains("standaloneMode")) {
            if (!store.commitChecked { remove("standaloneMode").remove("requestId").remove("requested") }) return false
        }
        if (!store.contains("keepStrict")) return true
        return store.commitChecked {
            remove("keepStrict")
            // An external Off/Auto selection during an old strict session is not ours.
            if (store.getBoolean("keepStrict", false) && !strictStillSelected(context)) {
                remove("requested")
                remove("requestId")
            }
        }
    }

    fun strictConfigured(context: Context): Boolean =
        mode(context) == DNS_MODE_ON && !host(context).isNullOrBlank()

    fun strictStillSelected(context: Context) = strictConfigured(context) && owns(context)

    @Synchronized fun setKeepStrict(context: Context, value: Boolean): Boolean {
        if (stopRequested || DohVpnService.startingOrActive || requestId(context) != null) return false
        return prefs(context).commitChecked { putBoolean("keepStrict", value) }
    }

    fun owns(context: Context) = requested(context)?.let { it == host(context) } == true

    fun requestId(context: Context) = prefs(context).getString("requestId", null)

    @Synchronized fun activeRequestId(context: Context) = if (stopRequested) null else requestId(context)

    /** A pending/revalidating session is still the requested provider. Repeated network
     * callbacks must not tear it down simply because active (verified route) is null. */
    @Synchronized fun independentRequestMatches(context: Context, profileId: String, url: String): Boolean {
        if (activeRequestId(context) == null || Prefs(context).selectedDohId() != profileId) return false
        val store = prefs(context)
        return store.getString("requestDohId", null) == profileId &&
            store.getString("requestDohUrl", null) == url
    }

    /** Restore native DNS before releasing the TUN. Lease cleanup can follow its closure. */
    @Synchronized fun stopped(context: Context, id: String?, releaseLease: Boolean = true): Boolean {
        if (id == requestId(context)) {
            // Restore strict DNS only after the TUN has been released. While
            // the VPN still owns the default route, Android may permanently
            // invalidate its physical network's strict DNS validation.
            val restored = if (releaseLease) restore(context) else true
            if (releaseLease) {
                RecoveryLease.release(context, keepLease = !restored)
                stopRequested = false
            } else {
                // Keep the process-death recovery binding armed until the TUN has closed.
                pendingStopLease = id to restored
                stopRequested = true
            }
        } else if (requestId(context) == null && pendingStopLease == null && releaseLease) {
            stopRequested = false
        }
        // A stop from the settings page may already have restored the native mode.
        return mode(context) == DNS_MODE_ON && !host(context).isNullOrBlank()
    }

    // Do not mistake a cached validated network flag for working native DNS.
    // Cancel both the system query and all bound TLS sockets on a new session.
    private fun cancelNativeAttempt(attempt: NativeRecoveryAttempt) {
        if (nativeRecoveryAttempt !== attempt) return
        nativeRecoveryAttempt = null
        attempt.nativeTimeout?.let { revalidationHandler.removeCallbacks(it) }
        attempt.directTimeout?.let { revalidationHandler.removeCallbacks(it) }
        attempt.nativeTimeout = null
        attempt.directTimeout = null
        attempt.signal?.cancel()
        attempt.signal = null
        attempt.direct?.cancel()
        attempt.direct = null
    }

    private fun cancelNativeRevalidation() {
        nativeRevalidation?.let { revalidationHandler.removeCallbacks(it) }
        nativeRevalidation = null
        nativeNetworkObserver?.let { (manager, callback) ->
            runCatching { manager.unregisterNetworkCallback(callback) }
        }
        nativeNetworkObserver = null
        nativeRecoveryAttempt?.let(::cancelNativeAttempt)
    }

    /** Provider-to-provider handoff differs from a final Off: restore the
     * user's strict setting at TUN release, but do not start an independent
     * probe of that old provider while a replacement is being prepared. */
    @Synchronized fun beginTransportSwitch(context: Context): Long {
        val token = ++transportSwitchGeneration
        transportSwitch = token to requestId(context)
        cancelNativeRevalidation()
        return token
    }

    @Synchronized fun finishTransportSwitch(context: Context, token: Long) {
        if (transportSwitch?.first != token) return
        transportSwitch = null
        // A failed/cancelled switch can leave the user on native strict DNS.
        // Resume its normal recovery, only when there is no replacement VPN.
        if (!stopRequested && !restoreFailed.value && requestId(context) == null &&
            !DohVpnService.startingOrActive && strictConfigured(context)) {
            host(context)?.let { revalidateNativeNetwork(context, it) }
        }
    }

    @Synchronized fun transportSwitchCurrent(token: Long) = transportSwitch?.first == token

    private fun notifyNativeDns(app: Context) {
        runCatching {
            app.contentResolver.notifyChange(Settings.Global.getUriFor(PRIVATE_DNS_MODE), null, 0)
        }.onFailure { android.util.Log.w("SparkleBridge", "strict DNS notification failed", it) }
    }

    private fun verifyNativeConnectivity(app: Context, cm: ConnectivityManager,
        network: Network, expectedHost: String, owner: Runnable, started: Long,
        policy: NativeDnsRevalidation, nativeAnswered: () -> Unit,
    ) {
        fun current(): Boolean {
            val caps = cm.getNetworkCapabilities(network)
            return nativeRevalidation === owner && !stopRequested && requestId(app) == null &&
                !DohVpnService.startingOrActive && mode(app) == DNS_MODE_ON &&
                host(app) == expectedHost && cm.activeNetwork == network &&
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }
        fun strictActive(): Boolean {
            val links = cm.getLinkProperties(network)
            return links?.isPrivateDnsActive == true &&
                links.privateDnsServerName.equals(expectedHost, ignoreCase = true)
        }
        fun validated() = cm.getNetworkCapabilities(network)
            ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true

        if (!current() || !strictActive() || nativeRecoveryAttempt != null) return
        val attempt = NativeRecoveryAttempt(network)
        nativeRecoveryAttempt = attempt
        fun owned() = nativeRecoveryAttempt === attempt && current()

        fun reportConnectivity(hasConnectivity: Boolean) {
            if (!owned()) return
            runCatching { cm.reportNetworkConnectivity(network, hasConnectivity) }
                .onSuccess { android.util.Log.i("QtHandover",
                    "nativeConnectivityHint=$hasConnectivity elapsedMs=${SystemClock.elapsedRealtime() - started}") }
                .onFailure { android.util.Log.w("SparkleBridge", "physical network revalidation request failed", it) }
        }

        fun resolve(decision: NativeProbeEvidence.Decision) {
            if (!owned() || !strictActive()) {
                policy.resetFailureEvidence()
                cancelNativeAttempt(attempt)
                return
            }
            when (decision) {
                NativeProbeEvidence.Decision.WAIT -> return
                NativeProbeEvidence.Decision.NATIVE_READY -> {
                    policy.resetFailureEvidence()
                    nativeAnswered()
                    if (!validated()) reportConnectivity(true)
                }
                NativeProbeEvidence.Decision.STRICT_REFRESH -> {
                    // Do not restart Android's resolver after its first error:
                    // a post-TUN validation callback can describe a transient
                    // configuration. Require repeated actual DNS failures on
                    // the same strict network with independent TLS proof.
                    if (policy.allowStrictRefresh()) {
                        notifyNativeDns(app)
                        if (!validated()) reportConnectivity(true)
                        android.util.Log.i("QtHandover", "nativeRecovery=refresh-strict elapsedMs=${SystemClock.elapsedRealtime() - started}")
                    } else {
                        android.util.Log.i("QtHandover", "nativeRecovery=refresh-deferred elapsedMs=${SystemClock.elapsedRealtime() - started}")
                    }
                }
                NativeProbeEvidence.Decision.BOTH_FAILED -> {
                    // DNS failure, even on both paths, does not prove that the
                    // bearer itself is disconnected. Avoid a false negative
                    // network hint; keep strict DNS and let Android retry.
                    policy.resetFailureEvidence()
                    android.util.Log.i("QtHandover", "nativeRecovery=both-unavailable elapsedMs=${SystemClock.elapsedRealtime() - started}")
                }
            }
            cancelNativeAttempt(attempt)
        }

        fun directFinished(result: NativeDotProbe.Result) {
            synchronized(SparkleBridge) {
                if (nativeRecoveryAttempt !== attempt || attempt.direct == null) return
                attempt.directTimeout?.let { revalidationHandler.removeCallbacks(it) }
                attempt.directTimeout = null
                attempt.direct?.cancel()
                attempt.direct = null
                if (!owned()) {
                    cancelNativeAttempt(attempt)
                    return
                }
                val answered = result == NativeDotProbe.Result.ANSWER
                cc.skysparkle.sparkledns.DnsDiagnosis.native(if (answered) cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.DIRECT_TLS_ANSWER else cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.DIRECT_TLS_UNAVAILABLE, SystemClock.elapsedRealtime() - started)
                android.util.Log.i("QtHandover",
                    "nativeDotProbe=${if (answered) "answer" else "unavailable"} reason=${result.name.lowercase()} validated=${validated()} elapsedMs=${SystemClock.elapsedRealtime() - started}")
                resolve(attempt.evidence.directResult(answered))
            }
        }

        fun direct() {
            if (!owned()) {
                cancelNativeAttempt(attempt)
                return
            }
            val probe = NativeDotProbe(app, network, expectedHost, {
                synchronized(SparkleBridge) { owned() }
            }, { result ->
                revalidationHandler.post { directFinished(result) }
            })
            attempt.direct = probe
            val timeout = Runnable { directFinished(NativeDotProbe.Result.TIMEOUT) }
            attempt.directTimeout = timeout
            if (revalidationHandler.postDelayed(timeout, 4_000L)) probe.start()
            else directFinished(NativeDotProbe.Result.ERROR)
        }

        fun nativeFinished(answered: Boolean?) {
            synchronized(SparkleBridge) {
                if (nativeRecoveryAttempt !== attempt || attempt.signal == null) return
                val signal = attempt.signal
                attempt.signal = null
                attempt.nativeTimeout?.let { revalidationHandler.removeCallbacks(it) }
                attempt.nativeTimeout = null
                signal?.cancel()
                if (!owned()) {
                    cancelNativeAttempt(attempt)
                    return
                }
                // A missing active strict configuration or our own timeout is
                // not an actual Android resolver error; do not turn it into a
                // failure that can trigger reconfiguration.
                if (answered == null || !strictActive()) {
                    policy.resetFailureEvidence()
                    cc.skysparkle.sparkledns.DnsDiagnosis.native(cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.NATIVE_UNAVAILABLE, SystemClock.elapsedRealtime() - started)
                    android.util.Log.i("QtHandover", "nativeProbe=inconclusive validated=${validated()} elapsedMs=${SystemClock.elapsedRealtime() - started}")
                    cancelNativeAttempt(attempt)
                    return
                }
                val usable = answered
                cc.skysparkle.sparkledns.DnsDiagnosis.native(if (usable) cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.NATIVE_ANSWER else cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.NATIVE_UNAVAILABLE, SystemClock.elapsedRealtime() - started)
                android.util.Log.i("QtHandover",
                    "nativeProbe=${if (usable) "answer" else "unavailable"} validated=${validated()} elapsedMs=${SystemClock.elapsedRealtime() - started}")
                resolve(attempt.evidence.nativeResult(usable))
            }
        }

        // Two independent proofs run concurrently. A successful native query
        // cancels the TLS diagnostic immediately; the TLS proof can never
        // substitute for actual Android strict DNS validation.
        if (cc.skysparkle.sparkledns.ResolverCatalog.dot(expectedHost) == null) {
            cancelNativeAttempt(attempt)
            return
        }
        direct()
        if (!owned()) return
        if (!strictActive()) {
            policy.resetFailureEvidence()
            cancelNativeAttempt(attempt)
            return
        }
        val signal = CancellationSignal()
        attempt.signal = signal
        val timeout = Runnable { nativeFinished(null) }
        attempt.nativeTimeout = timeout
        if (!revalidationHandler.postDelayed(timeout, 5_000L)) {
            nativeFinished(null)
            return
        }
        try {
            DnsResolver.getInstance().query(
                network, "qt-native-recovery-${java.util.UUID.randomUUID()}.example.org", DnsResolver.TYPE_A,
                DnsResolver.FLAG_NO_CACHE_LOOKUP or DnsResolver.FLAG_NO_CACHE_STORE,
                app.mainExecutor, signal,
                object : DnsResolver.Callback<List<InetAddress>> {
                    override fun onAnswer(answer: List<InetAddress>, rcode: Int) =
                        nativeFinished(rcode == 0 || rcode == 3)
                    override fun onError(error: DnsResolver.DnsException) = nativeFinished(false)
                }
            )
        } catch (_: RuntimeException) {
            nativeFinished(null)
        }
    }

    private fun revalidateNativeNetwork(context: Context, expectedHost: String) {
        cancelNativeRevalidation()
        val app = context.applicationContext
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return
        val started = SystemClock.elapsedRealtime()
        cc.skysparkle.sparkledns.DnsDiagnosis.native(cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.REVALIDATION_BEGIN)
        val policy = NativeDnsRevalidation(started)
        val task = object : Runnable {
            private var answeredNetwork: Network? = null
            override fun run() {
                synchronized(SparkleBridge) {
                    if (nativeRevalidation !== this) return
                    val now = SystemClock.elapsedRealtime()
                    val network = cm.activeNetwork
                    val caps = network?.let { cm.getNetworkCapabilities(it) }
                    val physical = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                        !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    val links = network?.let { cm.getLinkProperties(it) }
                    val strict = physical && links?.isPrivateDnsActive == true &&
                        links.privateDnsServerName.equals(expectedHost, ignoreCase = true)
                    val ready = strict && caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                    if (!strict || answeredNetwork != network) answeredNetwork = null
                    val sameSelection = mode(app) == DNS_MODE_ON && host(app) == expectedHost
                    val busy = stopRequested || requestId(app) != null || DohVpnService.startingOrActive
                    if (policy.observePhysicalNetwork(if (physical) network?.networkHandle else null)) {
                        android.util.Log.i("QtHandover", "nativeRevalidation=network-replaced attempts=${policy.attempts} elapsedMs=${now - started}")
                    }
                    policy.observeStrictNetwork(if (strict) network?.networkHandle else null)
                    nativeRecoveryAttempt?.takeIf { !strict || it.network != network }?.let(::cancelNativeAttempt)
                    when (val decision = policy.next(now, sameSelection, busy, physical, strict, ready,
                        answeredNetwork != null, nativeRecoveryAttempt != null)) {
                        NativeDnsRevalidation.Decision.PROBE -> {
                            answeredNetwork = null
                            android.util.Log.i("QtHandover", "nativeRevalidation=probe attempts=${policy.attempts} elapsedMs=${now - started}")
                            if (network != null) verifyNativeConnectivity(app, cm, network, expectedHost, this, started, policy) {
                                answeredNetwork = network
                            }
                        }
                        NativeDnsRevalidation.Decision.WAIT -> Unit
                        else -> {
                            cc.skysparkle.sparkledns.DnsDiagnosis.native(when (decision) {
                                NativeDnsRevalidation.Decision.READY -> cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.REVALIDATION_READY
                                NativeDnsRevalidation.Decision.EXPIRED -> cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.REVALIDATION_TIMEOUT
                                else -> cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.REVALIDATION_CANCELLED
                            }, now - started)
                            android.util.Log.i("QtHandover", "nativeRevalidation=${decision.name.lowercase()} attempts=${policy.attempts} elapsedMs=${now - started}")
                            cancelNativeRevalidation()
                            return
                        }
                    }
                    revalidationHandler.postDelayed(this, 500L)
                }
            }
        }
        nativeRevalidation = task
        // React to the actual return of the physical default and to Android's
        // strict-DNS link/validation changes. Periodic checks remain only as a
        // bounded safety net for devices that miss callbacks.
        val observer = object : ConnectivityManager.NetworkCallback() {
            private fun wake() {
                synchronized(SparkleBridge) {
                    if (nativeRevalidation !== task) return
                    revalidationHandler.removeCallbacks(task)
                    revalidationHandler.post(task)
                }
            }
            override fun onAvailable(network: Network) = wake()
            override fun onLost(network: Network) = wake()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = wake()
            override fun onLinkPropertiesChanged(network: Network, links: android.net.LinkProperties) = wake()
        }
        if (runCatching { cm.registerDefaultNetworkCallback(observer, revalidationHandler) }.isSuccess)
            nativeNetworkObserver = cm to observer
        if (!revalidationHandler.post(task)) cancelNativeRevalidation()
    }

    @Synchronized fun released(context: Context, id: String?) {
        val pending = pendingStopLease
        if (pending != null && pending.first == id) {
            pendingStopLease = null
            // The service calls released() only after closing the TUN.
            // Reapply the user's existing strict DNS setting at that point,
            // without any automatic/cleartext fallback.
            // Only refresh the native resolver if this exact session borrowed
            // the user's strict mode. An external DNS selection must win.
            val borrowedHost = requested(context)?.takeIf {
                !keepStrict(context) && owns(context) && mode(context) == DNS_MODE_OFF
            }
            val restored = restore(context)
            cc.skysparkle.sparkledns.DnsDiagnosis.native(if (restored) cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.RESTORE_OK else cc.skysparkle.sparkledns.DnsDiagnosis.NativeEvent.RESTORE_FAILED)
            RecoveryLease.release(context, keepLease = !restored)
            stopRequested = false
            if (restored && borrowedHost != null && mode(context) == DNS_MODE_ON && host(context) == borrowedHost) {
                if (id != null && transportSwitch?.second == id) {
                    android.util.Log.i("QtRoute", "stage=switch-native-refresh-deferred")
                } else revalidateNativeNetwork(context, borrowedHost)
            }
        } else if (pending == null && (requestId(context) == null || requestId(context) == id)) {
            // A failed callback must not leave the app permanently unable to start.
            // If ownership remains, the pre-existing recovery lease stays armed.
            stopRequested = false
        }
    }

    // Keep strict native DNS until the reader is up. Only borrow the mode, never erase the host.
    /** Only a confirmed, named compatibility session can keep its TUN.
     * Standalone/native-strict transitions continue through the existing
     * explicit ownership/stop path. */
    @Synchronized fun liveSwitchCandidateId(context: Context): String? =
        activeRequestId(context)?.takeIf {
            !keepStrict(context) && !restoreFailed.value && owns(context) &&
                enabled(context) && mode(context) == DNS_MODE_OFF &&
                standaloneMode(context) == null && Prefs(context).selectedDohId() == null &&
                DohVpnService.startingOrActive
        }

    @Synchronized fun liveSwitchId(context: Context): String? =
        liveSwitchCandidateId(context)?.takeIf { DohVpnService.active.value != null }

    @Synchronized fun commitLiveSwitch(
        context: Context, id: String, newHost: String,
        transport: cc.skysparkle.sparkledns.DnsTransport, expectedUrl: String
    ): Boolean {
        if (liveSwitchId(context) != id) return false
        val oldHost = requested(context) ?: return false
        val oldUrl = prefs(context).getString("requestDohUrl", null) ?: return false
        val config = Prefs(context)
        val candidate = if (transport == cc.skysparkle.sparkledns.DnsTransport.DOT)
            cc.skysparkle.sparkledns.ResolverCatalog.dot(newHost) else config.httpsProvider(newHost)
        if (candidate?.url != expectedUrl || DohVpnService.active.value?.url != oldUrl) return false
        val oldChoice = config.transportChoice(newHost)
        // The recovery process must be able to restore strict DNS even if this
        // process dies in the middle of changing the native hostname.
        if (!RecoveryLease.armTransition(context, id, oldHost, newHost)) return false
        val committed = runCatching {
            config.chooseLiveHostnameTransport(newHost, transport) &&
                (oldHost == newHost || Settings.Global.putString(context.contentResolver, PRIVATE_DNS_SPECIFIER, newHost)) &&
                mode(context) == DNS_MODE_OFF && host(context) == newHost &&
                prefs(context).commitChecked {
                    putString("requested", newHost).putString("requestDohUrl", expectedUrl)
                } && RecoveryLease.arm(context, id, newHost)
        }.getOrDefault(false)
        if (committed) {
            cancelNativeRevalidation()
            runCatching { RecoveryJob.schedule(context) }
            return true
        }

        // Restore the old selection, but never overwrite an external DNS
        // choice. Keep the two-host lease until the rollback is complete.
        val restored = runCatching {
            val currentHost = host(context)
            val hostOk = mode(context) == DNS_MODE_OFF && (currentHost == oldHost ||
                (currentHost == newHost && Settings.Global.putString(context.contentResolver, PRIVATE_DNS_SPECIFIER, oldHost)))
            val prefsOk = config.restoreLiveHostnameTransport(oldHost, newHost, oldChoice)
            val bridgeOk = prefs(context).commitChecked {
                putString("requested", oldHost).putString("requestDohUrl", oldUrl)
            }
            hostOk && prefsOk && bridgeOk && RecoveryLease.arm(context, id, oldHost)
        }.getOrDefault(false)
        if (!restored) {
            // Recover only an owned hostname before releasing a failed switch.
            // If recovery itself fails, retain the lease for process-death/job recovery.
            val safe = runCatching { RecoveryLease.recover(context, id) }.getOrDefault(false) ||
                mode(context) == DNS_MODE_ON || host(context) !in listOf(oldHost, newHost)
            if (safe) stop(context)
            else {
                restoreFailed.value = true
                RecoveryJob.schedule(context)
            }
        }
        return false
    }

    @Synchronized fun connected(context: Context, url: String, requireLease: Boolean = false): Boolean {
        if (stopRequested) return false
        if (!enabled(context)) return false
        val config = Prefs(context)
        if (standaloneMode(context) != null) {
            return standaloneStillSelected(context) && config.selectedDohProvider()?.url == url
        }
        val target = requested(context) ?: return false
        if (target != host(context) || url != config.filterProvider(target)?.url) return false
        if (keepStrict(context)) return mode(context) == DNS_MODE_ON
        RecoveryJob.schedule(context)
        if (requireLease && !RecoveryLease.arm(context, requestId(context), target)) return false
        return when (mode(context)) {
            DNS_MODE_ON -> Settings.Global.putString(context.contentResolver, PRIVATE_DNS_MODE, DNS_MODE_OFF) && mode(context) == DNS_MODE_OFF
            DNS_MODE_OFF -> true
            else -> false
        }
    }

    @Synchronized fun restore(context: Context, forget: Boolean = true): Boolean {
        if (!keepStrict(context) && owns(context) && mode(context) == DNS_MODE_OFF &&
            !runCatching { Settings.Global.putString(context.contentResolver, PRIVATE_DNS_MODE, DNS_MODE_ON) && mode(context) == DNS_MODE_ON }.getOrDefault(false)
        ) {
            restoreFailed.value = true
            RecoveryJob.schedule(context)
            return false
        }
        restoreFailed.value = false
        if (forget) prefs(context).edit { remove("requested").remove("requestId").remove("standaloneMode").remove("requestDohId").remove("requestDohUrl") }
        return true
    }

    @Synchronized fun stop(context: Context, nativeApplied: Boolean = false, reason: String = "APP"): Boolean {
        val active = DohVpnService.startingOrActive
        if (requested(context) == null && requestId(context) == null && !active && DohVpnService.active.value == null) {
            stopRequested = false
            return true
        }
        if (nativeApplied) {
            if (!prefs(context).commitChecked { remove("requested").remove("requestId").remove("standaloneMode").remove("requestDohId").remove("requestDohUrl") }) return false
            RecoveryLease.release(context)
            restoreFailed.value = false
        } else if (!active) {
            // No TUN to release: restore immediately and retain a failed recovery lease.
            val restored = restore(context)
            RecoveryLease.release(context, keepLease = !restored)
        }
        // While a TUN exists, the service restores strict native DNS immediately before
        // closing it. Keep the DNS ownership handover coordinated by the service
        // instead of starting native validation while a stop intent is pending.
        stopRequested = active
        val stopping = runCatching {
            val intent = Intent(context, DohVpnService::class.java)
            if (active) {
                context.startService(intent.setAction(DohVpnService.ACTION_STOP)
                    .putExtra(DohVpnService.EXTRA_STOP_REASON, reason)) != null
            } else {
                context.stopService(intent)
                true
            }
        }.getOrDefault(false)
        if (!stopping) {
            // Keep the recovery lease armed if restoring failed. Never introduce a
            // different resolver or switch the user's Private DNS mode to automatic.
            if (!nativeApplied && active) {
                val restored = restore(context)
                RecoveryLease.release(context, keepLease = !restored)
            }
            stopRequested = false
        }
        return stopping && !restoreFailed.value
    }

    /** Start a selected DoH profile even if Android has no native strict hostname. */
    @Synchronized fun startIndependent(context: Context, launch: Boolean = true): Boolean {
        if (stopRequested || !enabled(context)) return false
        runCatching { cc.skysparkle.sparkledns.Blocklist.addBypassProtectionOnce(context) }
        val config = Prefs(context)
        val provider = config.selectedDohProvider() ?: return false
        if (strictConfigured(context)) return start(context, host(context) ?: return false)
        val nativeMode = currentNonStrictMode(context)
        if (nativeMode != DNS_MODE_OFF && nativeMode != "opportunistic") return false
        val profileId = config.selectedDohId() ?: return false
        if (standaloneStillSelected(context) && independentRequestMatches(context, profileId, provider.url)) return true
        if (DohVpnService.startingOrActive || requestId(context) != null) return false
        cancelNativeRevalidation()
        val started = runCatching {
            if (VpnService.prepare(context) != null || VpnDetectionUtils.isVpnActive(context)) return@runCatching false
            val id = java.util.UUID.randomUUID().toString()
            if (!prefs(context).commitChecked {
                    remove("requested").putBoolean("keepStrict", false)
                        .putString("standaloneMode", nativeMode).putString("requestId", id)
                        .putString("requestDohId", profileId).putString("requestDohUrl", provider.url)
                }) return@runCatching false
            !launch || context.startForegroundService(Intent(context, DohVpnService::class.java)
                .setAction(DohVpnService.ACTION_START)) != null
        }.getOrDefault(false)
        if (!started) stop(context)
        return started
    }

    @Synchronized fun start(context: Context, hostname: String, launch: Boolean = true): Boolean {
        if (stopRequested) return false
        // One-time 2.7.23 upgrade, at the first tunnel start (not at process start).
        runCatching { cc.skysparkle.sparkledns.Blocklist.addBypassProtectionOnce(context) }
        val config = Prefs(context)
        val provider = config.filterProvider(hostname) ?: return false
        cancelNativeRevalidation()
        val strict = keepStrict(context)
        if (strict && (!strictConfigured(context) || host(context) != hostname)) return false
        val requiredMode = if (strict) DNS_MODE_ON else DNS_MODE_OFF
        if (owns(context) && mode(context) == requiredMode && DohVpnService.active.value == provider) return true
        if (owns(context) && (mode(context) == DNS_MODE_ON || mode(context) == DNS_MODE_OFF) &&
            activeRequestId(context) != null &&
            prefs(context).getString("requestDohId", null) == config.selectedDohId() &&
            prefs(context).getString("requestDohUrl", null) == provider.url) return true
        val started = runCatching {
            if (VpnService.prepare(context) != null || VpnDetectionUtils.isVpnActive(context)) return@runCatching false
            config.select(hostname)
            val requestId = java.util.UUID.randomUUID().toString()
            // Persist ownership before the service can change global settings.
            if (!prefs(context).commitChecked {
                    remove("standaloneMode").putBoolean("keepStrict", strict)
                        .putString("requested", hostname).putString("requestId", requestId)
                        .putString("requestDohId", config.selectedDohId())
                        .putString("requestDohUrl", provider.url)
                }) return@runCatching false
            !launch || context.startForegroundService(Intent(context, DohVpnService::class.java)
                .setAction(DohVpnService.ACTION_START)) != null
        }.getOrDefault(false)
        if (!started) stop(context)
        return started
    }
}
