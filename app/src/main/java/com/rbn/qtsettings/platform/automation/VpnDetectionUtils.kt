package com.rbn.qtsettings.platform.automation

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.provider.Settings
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
import com.rbn.qtsettings.platform.dns.AndroidDnsSystemGateway
import com.rbn.qtsettings.platform.dns.SparkleBridge
import android.util.Log
import com.rbn.qtsettings.utils.Constants.DNS_MODE_OFF
import com.rbn.qtsettings.utils.Constants.DNS_MODE_ON
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_MODE
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_SPECIFIER

/** A VPN close is asynchronous: a missing default network is not proof of release.
 * Require the same confirmed physical network to remain visible before restarting.
 */
internal class VpnReleaseGate<T : Any>(private val settleMs: Long = 500L) {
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

object VpnDetectionUtils {
    private const val TAG = "VpnDetectionUtils"

    fun isVpnActive(context: Context): Boolean {
        val connectivityManager =
            context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        return try {
            val activeNetwork = connectivityManager.activeNetwork
            if (activeNetwork != null) {
                val networkCapabilities =
                    connectivityManager.getNetworkCapabilities(activeNetwork)
                networkCapabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                    !cc.skysparkle.sparkledns.DohVpnService.startingOrActive
            } else {
                false
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error checking VPN status", e)
            false
        }
    }

    /** Used only after a requested VPN stop. Do not treat an absent or stale
     * default (or a still-published VPN) as a usable physical network.
     */
    internal fun releasedPhysicalDefault(context: Context): Network? = runCatching {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return@runCatching null
        val network = cm.activeNetwork ?: return@runCatching null
        val caps = cm.getNetworkCapabilities(network) ?: return@runCatching null
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true } ||
            cm.activeNetwork != network) null else network
    }.getOrNull()

    fun getCurrentPrivateDnsMode(context: Context): String {
        if (SparkleBridge.owns(context)) return DNS_MODE_ON
        return try {
            Settings.Global.getString(context.contentResolver, PRIVATE_DNS_MODE) ?: DNS_MODE_OFF
        } catch (e: Exception) {
            Log.e(TAG, "Error getting current Private DNS mode", e)
            DNS_MODE_OFF
        }
    }

    fun getCurrentPrivateDnsHostname(context: Context): String? {
        return try {
            Settings.Global.getString(context.contentResolver, PRIVATE_DNS_SPECIFIER)
        } catch (e: Exception) {
            Log.e(TAG, "Error getting current Private DNS hostname", e)
            null
        }
    }

    fun setPrivateDnsOff(context: Context) = AndroidDnsSystemGateway(context).apply(DnsTarget.Off)

    fun restorePrivateDns(context: Context, mode: String, hostname: String? = null): Boolean {
        return AndroidDnsSystemGateway(context).apply(when (mode) {
            DNS_MODE_OFF -> DnsTarget.Off
            DNS_MODE_ON -> if (hostname.isNullOrBlank()) return false else DnsTarget.Hostname(hostname)
            else -> DnsTarget.Automatic
        })
    }

    fun createVpnNetworkCallback(
        onVpnConnected: () -> Unit,
        onVpnDisconnected: () -> Unit
    ): ConnectivityManager.NetworkCallback {
        return object : ConnectivityManager.NetworkCallback() {
            private val observed = mutableSetOf<Network>()
            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities
            ) {
                if (networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    !cc.skysparkle.sparkledns.DohVpnService.startingOrActive) {
                    observed.add(network)
                    Log.d(TAG, "VPN network detected")
                    onVpnConnected()
                }
            }

            override fun onLost(network: Network) {
                if (!observed.remove(network)) return
                Log.d(TAG, "Network lost, checking remaining VPN status")
                onVpnDisconnected()
            }
        }
    }

    fun registerVpnCallback(
        context: Context,
        callback: ConnectivityManager.NetworkCallback
    ) {
        try {
            val connectivityManager =
                context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
                .build()
            connectivityManager.registerNetworkCallback(request, callback)
            Log.d(TAG, "VPN network callback registered")
        } catch (e: Exception) {
            Log.e(TAG, "Error registering VPN network callback", e)
        }
    }

    fun unregisterVpnCallback(
        context: Context,
        callback: ConnectivityManager.NetworkCallback
    ) {
        try {
            val connectivityManager =
                context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            connectivityManager.unregisterNetworkCallback(callback)
            Log.d(TAG, "VPN network callback unregistered")
        } catch (e: Exception) {
            Log.e(TAG, "Error unregistering VPN network callback", e)
        }
    }
}
