package com.rbn.qtsettings.platform.ddns

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import androidx.core.content.edit
import cc.skysparkle.sparkledns.DdnsOutcome
import cc.skysparkle.sparkledns.DdnsProvider
import cc.skysparkle.sparkledns.DdnsTarget
import cc.skysparkle.sparkledns.DdnsTransport
import cc.skysparkle.sparkledns.Prefs
import cc.skysparkle.sparkledns.TransferGuard
import cc.skysparkle.sparkledns.commitChecked
import com.rbn.qtsettings.platform.update.DeviceSecret
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class DdnsState(
    val target: DdnsTarget? = null,
    val enabled: Boolean = false,
    val result: String = "",
    val lastSuccess: Long = 0,
    val busy: Boolean = false
)

// Bind the ciphertext to the destination. An edited hostname or server always needs a new secret.
internal fun DdnsTarget.binding() = listOf(provider.name, hostname, endpoint, username).joinToString("\u0000")

internal class DdnsManager(private val app: Context) {
    private val prefs = app.getSharedPreferences("private_ddns", Context.MODE_PRIVATE)
    private val key = DeviceSecret("quicktile.ddns.v1")
    private val scheduler get() = requireNotNull(app.getSystemService(JobScheduler::class.java))
    private val cm get() = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
    private val mutable = MutableStateFlow(readState())
    val state = mutable.asStateFlow()
    private var running: TransferGuard? = null
    private var handover = false
    private var listener: ConnectivityManager.NetworkCallback? = null

    private fun readState(): DdnsState {
        fun text(k: String) = prefs.getString(k, "").orEmpty()
        val target = runCatching {
            if (!prefs.contains("secret")) return@runCatching null
            DdnsTarget.parse(DdnsProvider.valueOf(text("provider")), text("name"), text("url"), text("user"))
        }.getOrNull()
        return DdnsState(target, target != null && prefs.getBoolean("enabled", false),
            text("result"), prefs.getLong("success", 0))
    }

    @Synchronized fun save(target: DdnsTarget, secret: String, enabled: Boolean) {
        val token = if (secret.isEmpty()) {
            require(target == state.value.target)
            requireNotNull(prefs.getString("secret", null))
        } else {
            require(target.validSecret(secret))
            key.seal(secret, target.binding())
        }
        check(prefs.commitChecked {
            clear()
            putString("secret", token)
            putString("name", target.hostname)
            putString("provider", target.provider.name)
            putString("url", target.endpoint)
            putString("user", target.username)
            putBoolean("enabled", enabled)
        })
        resetWork()
        if (enabled) resume(immediate = true)
    }

    @Synchronized fun switch(enabled: Boolean) {
        check(state.value.target != null)
        check(prefs.commitChecked { putBoolean("enabled", enabled); remove("result") })
        resetWork()
        if (enabled) resume(immediate = true)
    }

    @Synchronized fun clear() {
        check(prefs.commitChecked { clear() })
        resetWork()
        key.clear()
    }

    private fun resetWork() {
        handover = false
        running?.cancel()
        running = null
        mutable.value = readState()
        listener?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        listener = null
        scheduler.cancel(PERIODIC)
        scheduler.cancel(CHANGE)
    }

    private fun job(id: Int) = JobInfo.Builder(id, ComponentName(app, DdnsJob::class.java))
        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)

    @Synchronized fun resume(immediate: Boolean = false) {
        if (!state.value.enabled) return
        if (scheduler.getPendingJob(PERIODIC) == null) {
            val scheduled = scheduler.schedule(job(PERIODIC).setPeriodic(30 * 60_000L).setPersisted(true).build())
            if (scheduled != JobScheduler.RESULT_SUCCESS) {
                switch(false)
                error("DDNS schedule unavailable")
            }
        }
        if (listener == null) {
            val callback = object : ConnectivityManager.NetworkCallback() {
                private var previous: String? = null
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = changed(network)
                override fun onLinkPropertiesChanged(network: Network, links: LinkProperties) = changed(network)
                override fun onLost(network: Network) { previous = "" }
                private fun changed(network: Network) {
                    if (network != cm.activeNetwork) return
                    val caps = cm.getNetworkCapabilities(network) ?: return
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return
                    val wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    val mobile = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    val links = cm.getLinkProperties(network) ?: return
                    val current = "$network/$wifi/$mobile/${links.linkAddresses}"
                    if (current == previous) return
                    val initial = previous == null
                    previous = current
                    synchronized(this@DdnsManager) {
                        if (listener !== this) return
                        if (initial && (running != null || System.currentTimeMillis() -
                            prefs.getLong("attempt", 0) in 0L..59_999L)) return
                        if (running != null) {
                            handover = true
                            running?.cancel()
                        } else runCatching {
                            if (scheduler.getPendingJob(CHANGE) == null) enqueue(false)
                        }
                    }
                }
            }
            cm.registerDefaultNetworkCallback(callback)
            listener = callback
        }
        if (immediate) enqueue(true)
    }

    @Synchronized fun enqueue(manual: Boolean) {
        if (!state.value.enabled || running != null) return
        // Coalesce bursts of Android network callbacks. A public NAT change may
        // produce no callback at all, so retain the low-frequency periodic job.
        val elapsed = System.currentTimeMillis() - prefs.getLong("attempt", 0)
        val delay = if (manual) 0L else if (elapsed in 0L..59_999L) 60_000L - elapsed else 5_000L
        val request = job(CHANGE).setMinimumLatency(delay).build()
        check(scheduler.schedule(request) == JobScheduler.RESULT_SUCCESS)
        mutable.value = state.value.copy(result = "Vorgemerkt · wartet auf Netzwerk oder Android")
    }

    fun run(guard: TransferGuard) {
        val (target, ciphertext) = synchronized(this) {
            val current = state.value
            if (!current.enabled || running != null) return
            val target = current.target ?: return
            val encrypted = prefs.getString("secret", null) ?: return
            guard.checkActive()
            running = guard
            mutable.value = current.copy(busy = true, result = "IPv4 wird aktualisiert …")
            prefs.edit { putLong("attempt", System.currentTimeMillis()) }
            target to encrypted
        }
        val outcome = runCatching {
            if (Prefs(app).resolve().url.isBlank()) return@runCatching null
            val secret = runCatching { key.open(ciphertext, target.binding()) }
                .getOrElse { return@runCatching DdnsOutcome.REJECTED }
            guard.checkActive()
            DdnsTransport.update(app, target, secret, guard)
        }.getOrDefault(DdnsOutcome.RETRY)
        synchronized(this) {
            if (running !== guard) return
            running = null
            if (handover) {
                handover = false
                mutable.value = readState()
                // Give an already running change job time to finish before replacing it.
                android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
                    synchronized(this) {
                        if (state.value.enabled && state.value.target == target)
                            runCatching { enqueue(false) }
                    }
                }, 1_000L)
                return
            }
            val message = when (outcome) {
                DdnsOutcome.UPDATED -> "IPv4 aktualisiert"
                DdnsOutcome.UNCHANGED -> "IPv4 unverändert"
                DdnsOutcome.REJECTED -> "DDNS angehalten · Hostname und Zugangsdaten prüfen"
                DdnsOutcome.RETRY -> "Verbindung fehlgeschlagen · erneuter Versuch folgt"
                null -> "Zuerst einen DNS-Anbieter einrichten"
            }
            prefs.edit {
                putString("result", message)
                if (outcome == DdnsOutcome.UPDATED || outcome == DdnsOutcome.UNCHANGED)
                    putLong("success", System.currentTimeMillis())
                if (outcome == DdnsOutcome.REJECTED) putBoolean("enabled", false)
            }
            mutable.value = readState()
            if (outcome == DdnsOutcome.REJECTED) resetWork()
        }
    }

    @Synchronized fun cancel(guard: TransferGuard) {
        guard.cancel()
        if (running === guard) {
            handover = false
            running = null
            mutable.value = readState()
        }
    }

    private companion object {
        const val PERIODIC = 42501
        const val CHANGE = 42502
    }
}
