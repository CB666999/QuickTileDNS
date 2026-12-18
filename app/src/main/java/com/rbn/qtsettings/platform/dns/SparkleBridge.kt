package com.rbn.qtsettings.platform.dns

import android.content.Context
import androidx.core.content.edit
import cc.skysparkle.sparkledns.commitChecked
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import java.net.Inet4Address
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
    private data class StopLease(val id: String?, val restored: Boolean, val refreshHost: String?)
    private var pendingStopLease: StopLease? = null
    private var nativeRefreshGeneration = 0L

    fun resumeAfterBoot(context: Context) {
        if (!Prefs(context).boot || !enabled(context) || mode(context) != DNS_MODE_ON) return
        val name = host(context) ?: return
        if (Prefs(context).provider(name) == null) return
        if (android.net.VpnService.prepare(context) == null && !VpnDetectionUtils.isVpnActive(context)) {
            start(context, name)
        }
    }

    fun profile(host: String) = cc.skysparkle.sparkledns.ResolverCatalog.profile(host)

    @Synchronized fun syncProfile(context: Context) {
        val target = AndroidDnsSystemGateway(context).read() as? com.rbn.qtsettings.feature.dns.domain.DnsTarget.Hostname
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
    // Read the previous session mode only to restore a borrowed setting safely.
    fun keepStrict(context: Context) = prefs(context).getBoolean("keepStrict", false)

    @Synchronized fun recoverAtLaunch(context: Context): Boolean {
        val store = prefs(context)
        if (!restore(context, forget = false)) return false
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

    /** Restore native DNS before releasing the TUN. Lease cleanup can follow its closure. */
    @Synchronized fun stopped(context: Context, id: String?, releaseLease: Boolean = true): Boolean {
        if (id == requestId(context)) {
            // Capture the borrowed strict setting before restore() clears ownership.
            val borrowedHost = host(context)?.takeIf {
                !keepStrict(context) && owns(context) && mode(context) == DNS_MODE_OFF
            }
            val restored = restore(context)
            if (releaseLease) {
                RecoveryLease.release(context, keepLease = !restored)
                stopRequested = false
            } else {
                // Keep the process-death recovery binding armed until the TUN has closed.
                pendingStopLease = StopLease(id, restored, borrowedHost?.takeIf { restored })
                stopRequested = true
            }
        } else if (requestId(context) == null && pendingStopLease == null && releaseLease) {
            stopRequested = false
        }
        // A stop from the settings page may already have restored the native mode.
        return mode(context) == DNS_MODE_ON && !host(context).isNullOrBlank()
    }

    @Synchronized fun released(context: Context, id: String?) {
        val pending = pendingStopLease
        if (pending != null && pending.id == id) {
            pendingStopLease = null
            RecoveryLease.release(context, keepLease = !pending.restored)
            stopRequested = false
            pending.refreshHost?.let { refreshNativeDnsAfterRelease(context, it) }
        } else if (pending == null && (requestId(context) == null || requestId(context) == id)) {
            // A failed callback must not leave the app permanently unable to start.
            // If ownership remains, the pre-existing recovery lease stays armed.
            stopRequested = false
        }
    }

    // The Settings write before TUN closure prevents a cleartext gap, but Android may
    // start private-DNS validation before the physical default route is restored.
    // Once that route is back, notify its existing Settings observer again. Do not
    // toggle Off/Automatic, replace the host or perform an unencrypted DNS probe.
    @Synchronized internal fun nativeRefreshAllowed(context: Context, expectedHost: String): Boolean =
        !stopRequested && requestId(context) == null && !DohVpnService.startingOrActive &&
            mode(context) == DNS_MODE_ON && host(context) == expectedHost

    private fun refreshNativeDnsAfterRelease(context: Context, expectedHost: String) {
        val app = context.applicationContext
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return
        val handler = Handler(Looper.getMainLooper())
        val generation = ++nativeRefreshGeneration
        val deadline = SystemClock.elapsedRealtime() + 5_000L
        val check = object : Runnable {
            override fun run() = synchronized(SparkleBridge) {
                if (generation != nativeRefreshGeneration ||
                    !nativeRefreshAllowed(app, expectedHost) ||
                    SystemClock.elapsedRealtime() >= deadline) return@synchronized
                val ready = runCatching {
                    val network = cm.activeNetwork ?: return@runCatching false
                    val caps = cm.getNetworkCapabilities(network) ?: return@runCatching false
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        cm.getLinkProperties(network)?.routes?.any {
                            it.isDefaultRoute && it.destination.address is Inet4Address
                        } == true && cm.activeNetwork == network
                }.getOrDefault(false)
                if (!ready) {
                    handler.postDelayed(this, 250L)
                    return@synchronized
                }
                runCatching {
                    app.contentResolver.notifyChange(Settings.Global.getUriFor(PRIVATE_DNS_MODE), null, 0)
                    Log.i("QtNativeDns", "Strict DNS refresh requested after physical route returned")
                }.onFailure {
                    // OEMs may restrict notification of Settings URIs. The original
                    // strict configuration and recovery mechanism remain in place.
                    Log.w("QtNativeDns", "Strict DNS refresh notification unavailable")
                }
                Unit
            }
        }
        // TUN close is asynchronous in ConnectivityService; allow the initial
        // removal callback to settle before looking for the physical default.
        handler.postDelayed(check, 500L)
    }

    // Keep strict native DNS until the reader is up. Only borrow the mode, never erase the host.
    @Synchronized fun connected(context: Context, url: String, requireLease: Boolean = false): Boolean {
        if (stopRequested) return false
        val target = requested(context) ?: return false
        if (!enabled(context) || target != host(context) || url != Prefs(context).provider(target)?.url) return false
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
        if (forget) prefs(context).edit { remove("requested").remove("requestId") }
        return true
    }

    @Synchronized fun stop(context: Context, nativeApplied: Boolean = false): Boolean {
        val active = DohVpnService.startingOrActive
        if (requested(context) == null && !active && DohVpnService.active.value == null) {
            stopRequested = false
            return true
        }
        if (nativeApplied) {
            nativeRefreshGeneration++
            if (!prefs(context).commitChecked { remove("requested").remove("requestId") }) return false
            RecoveryLease.release(context)
            restoreFailed.value = false
        } else if (!active) {
            // No TUN to release: restore immediately and retain a failed recovery lease.
            val restored = restore(context)
            RecoveryLease.release(context, keepLease = !restored)
        }
        // While a TUN exists, the service restores strict native DNS immediately before
        // closing it. Do not start Android's DoT validation while our full-tunnel policy
        // still intercepts port 853 and a stop intent is waiting to be processed.
        stopRequested = active
        val stopping = runCatching {
            val intent = Intent(context, DohVpnService::class.java)
            if (active) {
                context.startService(intent.setAction(DohVpnService.ACTION_STOP)) != null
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

    @Synchronized fun start(context: Context, hostname: String): Boolean {
        if (stopRequested) return false
        val config = Prefs(context)
        val provider = config.provider(hostname) ?: return false
        val strict = keepStrict(context)
        if (strict && (!strictConfigured(context) || host(context) != hostname)) return false
        val requiredMode = if (strict) DNS_MODE_ON else DNS_MODE_OFF
        if (owns(context) && mode(context) == requiredMode && DohVpnService.active.value == provider) return true
        nativeRefreshGeneration++
        val started = runCatching {
            if (VpnService.prepare(context) != null || VpnDetectionUtils.isVpnActive(context)) return@runCatching false
            config.select(hostname)
            val requestId = java.util.UUID.randomUUID().toString()
            // Persist ownership before the service can change global settings.
            if (!prefs(context).commitChecked { putBoolean("keepStrict", strict).putString("requested", hostname).putString("requestId", requestId) }) return@runCatching false
            context.startForegroundService(Intent(context, DohVpnService::class.java)
                .setAction(DohVpnService.ACTION_START)) != null
        }.getOrDefault(false)
        if (!started) stop(context)
        return started
    }
}
