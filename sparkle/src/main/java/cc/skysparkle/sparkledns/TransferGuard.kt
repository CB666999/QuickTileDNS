package cc.skysparkle.sparkledns

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import okhttp3.Call
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/** Stop a batch on network handover, including a blocked read. Never publish a partial file. */
class TransferGuard {
    private var wifi = false
    private var unmetered = false
    @Volatile private var validate: (() -> Boolean)? = null

    fun restrict(wifiOnly: Boolean, unmeteredOnly: Boolean = false) {
        wifi = wifiOnly
        unmetered = unmeteredOnly
    }

    private fun allowed(caps: NetworkCapabilities?): Boolean = caps != null && permitsTransfer(
        wifi, unmetered, caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
    )

    private val stopped = AtomicBoolean()
    @Volatile private var current: Call? = null
    fun cancel() {
        stopped.set(true)
        current?.cancel()
    }
    fun checkActive() {
        if (validate?.invoke() == false) cancel()
        if (stopped.get()) throw IOException("Transfer stopped")
    }
    internal fun <T> run(context: Context, call: Call, block: () -> T): T {
        val manager = requireNotNull(context.getSystemService(ConnectivityManager::class.java))
        val initial = manager.activeNetwork ?: throw IOException("Offline")
        val listener = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (network == initial && !allowed(caps)) cancel()
            }
            override fun onLost(network: Network) { if (network == initial) cancel() }
            override fun onAvailable(network: Network) { if (network != initial) cancel() }
        }
        checkActive()
        manager.registerDefaultNetworkCallback(listener)
        try {
            current = call
            validate = { manager.activeNetwork == initial && allowed(manager.getNetworkCapabilities(initial)) }
            checkActive()
            return block()
        } finally {
            validate = null
            current = null
            runCatching { manager.unregisterNetworkCallback(listener) }
        }
    }
}

internal fun permitsTransfer(wifiOnly: Boolean, unmeteredOnly: Boolean, wifi: Boolean,
                             cellular: Boolean, unmetered: Boolean): Boolean =
    (!wifiOnly || (wifi && !cellular)) && (!unmeteredOnly || unmetered)

internal fun RemoteList.due(now: Long, interval: UpdateInterval, retryAfter: Long): Boolean {
    if (!scheduled || interval == UpdateInterval.OFF) return false
    val period = interval.hours * 3600000L
    if (retryAfter in (now + 1)..(now + 3600000L)) return false
    return updated <= 0 || updated > now || now - updated >= period
}
