package com.rbn.qtsettings.platform.dns

import android.content.Context
import androidx.core.content.edit
import cc.skysparkle.sparkledns.commitChecked
import android.content.Intent
import android.net.VpnService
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
        if (DohVpnService.startingOrActive || requestId(context) != null) return false
        return prefs(context).commitChecked { putBoolean("keepStrict", value) }
    }

    fun owns(context: Context) = requested(context)?.let { it == host(context) } == true

    fun requestId(context: Context) = prefs(context).getString("requestId", null)

    /** Restore native DNS before release; Android validates it on the underlying network. */
    @Synchronized fun stopped(context: Context, id: String?): Boolean {
        if (id == requestId(context)) {
            val restored = restore(context)
            RecoveryLease.release(context, keepLease = !restored)
        }
        // A stop from the settings page may already have restored the native mode.
        return mode(context) == DNS_MODE_ON && !host(context).isNullOrBlank()
    }

    // Keep strict native DNS until the reader is up. Only borrow the mode, never erase the host.
    @Synchronized fun connected(context: Context, url: String, requireLease: Boolean = false): Boolean {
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
        if (requested(context) == null && !DohVpnService.startingOrActive && DohVpnService.active.value == null) return true
        if (nativeApplied) {
            if (!prefs(context).commitChecked { remove("requested").remove("requestId") }) return false
            RecoveryLease.release(context)
            restoreFailed.value = false
        }
        else {
            // The user explicitly requested stop. Even a failed Settings write must not
            // prevent the VPN from closing. Retain the recovery lease and surface failure.
            val restored = restore(context)
            RecoveryLease.release(context, keepLease = !restored)
        }
        val stopping = runCatching {
            val intent = Intent(context, DohVpnService::class.java)
            // Android binds the VPN while the TUN descriptor is open. stopService alone
            // cannot trigger onDestroy until the service explicitly closes that descriptor.
            if (DohVpnService.startingOrActive) {
                context.startService(intent.setAction(DohVpnService.ACTION_STOP)) != null
            } else {
                context.stopService(intent)
                true
            }
        }.getOrDefault(false)
        return stopping && !restoreFailed.value
    }

    @Synchronized fun start(context: Context, hostname: String): Boolean {
        val config = Prefs(context)
        val provider = config.provider(hostname) ?: return false
        val strict = keepStrict(context)
        if (strict && (!strictConfigured(context) || host(context) != hostname)) return false
        val requiredMode = if (strict) DNS_MODE_ON else DNS_MODE_OFF
        if (owns(context) && mode(context) == requiredMode && DohVpnService.active.value == provider) return true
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
