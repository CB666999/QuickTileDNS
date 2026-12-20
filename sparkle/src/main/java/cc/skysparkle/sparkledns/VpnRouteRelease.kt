package cc.skysparkle.sparkledns

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities

/** Shared gate for provider switches and recovery after a failed TUN reader.
 * A missing default network or an old VPN still published by Android is not
 * evidence of release. No DNS or Internet validation is required to restart.
 */
class VpnRouteReleaseGate<T : Any>(private val settleMs: Long = 500L) {
    private var candidate: T? = null
    private var since = 0L

    fun observe(network: T?, now: Long): Boolean {
        if (network == null || candidate != network) {
            candidate = network
            since = now
            return false
        }
        return now - since >= settleMs
    }
}

object VpnRouteRelease {
    @Suppress("DEPRECATION")
    fun physicalDefault(cm: ConnectivityManager): Network? = runCatching {
        val network = cm.activeNetwork ?: return@runCatching null
        val caps = cm.getNetworkCapabilities(network) ?: return@runCatching null
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            cm.getLinkProperties(network)?.interfaceName.isNullOrBlank() ||
            cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true } ||
            cm.activeNetwork != network) null else network
    }.getOrNull()
}
