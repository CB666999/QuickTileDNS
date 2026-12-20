package com.rbn.qtsettings

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.NetworkCapabilities
import android.os.CancellationSignal
import android.os.Process
import java.net.InetAddress
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit

/** Test APK only. Runs outside the VPN owner's UID. */
class IndependentDnsAuditReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val name = intent.getStringExtra("domain") ?: return
        if (!Regex("qt-upstream-[0-9a-f-]{36}\\.example\\.org").matches(name)) return
        val explicit = intent.getBooleanExtra("explicit", false)
        val pending = goAsync()
        Thread({
            val cancel = CancellationSignal()
            try {
                val cm = context.getSystemService(ConnectivityManager::class.java)
                val active = cm?.activeNetwork
                val vpn = active != null &&
                    cm?.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                val result = CompletableFuture<Int>()
                if (explicit && !vpn) {
                    pending.setResultData("uid=${Process.myUid()} activeVpn=$vpn noVpnBinding")
                } else {
                    DnsResolver.getInstance().query(
                        if (explicit) active else null, name, DnsResolver.TYPE_A,
                        DnsResolver.FLAG_NO_CACHE_LOOKUP or DnsResolver.FLAG_NO_CACHE_STORE,
                        Executor { it.run() }, cancel, object : DnsResolver.Callback<List<InetAddress>> {
                            override fun onAnswer(answer: List<InetAddress>, rcode: Int) { result.complete(rcode) }
                            override fun onError(error: DnsResolver.DnsException) { result.completeExceptionally(error) }
                        }
                    )
                    pending.setResultData("uid=${Process.myUid()} activeVpn=$vpn rcode=${result.get(5, TimeUnit.SECONDS)}")
                }
            } catch (e: Exception) {
                pending.setResultData("uid=${Process.myUid()} error=${e.javaClass.simpleName}")
            } finally {
                cancel.cancel()
                pending.finish()
            }
        }, "independent-dns-audit").start()
    }
}
