package cc.skysparkle.sparkledns

import android.content.Context
import okhttp3.Dns
import java.io.IOException
import java.net.InetAddress
import java.net.UnknownHostException

/** Refresh jobs can run without a VPN. Resolve list and redirect hosts through the same encrypted DNS profile. */
internal class ListDns(private val context: Context) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val provider = Prefs(context).resolve()
        if (provider.url.isEmpty()) throw UnknownHostException("Zuerst DNS-Anbieter in QuickTile aktivieren")
        val client = DohClient(context, provider, protectSocket = { DohVpnService.protectUpdate(it) })
        try {
            val query = DnsMessage.buildQuery(hostname).apply { put16(this, 0, 0) }
            return listAddresses(query, client.query(query))
        } catch (e: IOException) {
            throw UnknownHostException("Secure DNS lookup failed").apply { initCause(e) }
        } finally {
            client.shutdown()
        }
    }
}

internal fun listAddresses(query: ByteArray, response: ByteArray): List<InetAddress> {
    fun invalid(): Nothing = throw UnknownHostException("Invalid or missing IPv4 answer")
    if (!DnsMessage.isResponse(response) || DnsMessage.rcode(response) != 0 ||
        response[2].toInt() and 2 != 0 || u16(response, 4) != 1 ||
        u16(query, 0) != u16(response, 0) || DnsMessage.question(response) != DnsMessage.question(query)
    ) invalid()
    var offset = (skipName(response, 12) ?: invalid()) + 4
    val addresses = mutableListOf<InetAddress>()
    repeat(u16(response, 6)) {
        offset = skipName(response, offset) ?: invalid()
        if (offset + 10 > response.size) invalid()
        val length = u16(response, offset + 8)
        val start = offset + 10
        if (start + length > response.size) invalid()
        if (u16(response, offset) == 1 && u16(response, offset + 2) == 1 && length == 4) {
            addresses += InetAddress.getByAddress(response.copyOfRange(start, start + length))
        }
        offset = start + length
    }
    return addresses.ifEmpty { invalid() }
}
