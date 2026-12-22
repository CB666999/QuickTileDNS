package cc.skysparkle.sparkledns

import java.io.ByteArrayOutputStream
import java.util.Locale

/** Dedicated public resolver addresses only. Shared CDN addresses must not be blocked wholesale. */
internal object DnsEgressPolicy {
    val dedicatedResolverRoutes = listOf(
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2",
        "1.1.1.3", "1.0.0.3", "9.9.9.9", "149.112.112.112", "9.9.9.10",
        "149.112.112.10", "9.9.9.11", "149.112.112.11",
        "45.90.28.0", "45.90.30.0", "94.140.14.14", "94.140.15.15",
        "94.140.14.15", "94.140.15.16", "94.140.14.140", "94.140.14.141",
        "208.67.222.222", "208.67.220.220", "185.228.168.9", "185.228.169.9",
        "76.76.2.0", "76.76.10.0", "194.242.2.2"
    )
    private val resolverIps = dedicatedResolverRoutes.map { ip -> ip.split('.').fold(0) { value, octet -> (value shl 8) or octet.toInt() } }.toSet()
    private val hostSuffixes = setOf(
        "dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one",
        "dns.quad9.net", "dns.nextdns.io", "dns.adguard-dns.com", "dns.adguard.com",
        "doh.opendns.com", "doh.familyshield.opendns.com", "doh.cleanbrowsing.org",
        "dns.mullvad.net", "doh.dns.sb", "dns.controld.com", "freedns.controld.com",
        "doh.libredns.gr", "doh.dns4all.eu", "doh.umbrella.com"
    )
    fun blockHost(host: String): Boolean {
        val name = host.lowercase(Locale.ROOT).trimEnd('.')
        return hostSuffixes.any { name == it || name.endsWith(".$it") }
    }
    fun isDedicatedResolver(address: Int) = address in resolverIps
    fun blockTcp(address: Int, port: Int) = port != 53 && (port == 853 || address in resolverIps)
    // UDP/443 is deliberately disabled in this mode so HTTP/3/DoH3 can fall back to
    // TCP/TLS, where the visible hostname can be checked. QUIC-only apps may fail.
    fun blockUdp(address: Int, port: Int) = port != 53 && (port == 853 || port == 443 || address in resolverIps)
}

/** Reassembles the first TLS handshake across TCP segments AND TLS records.
 * Only inspects visible SNI. No TLS interception, no certificate installation.
 * Unknown HTTPS endpoints and encrypted ClientHello cannot be reliably classified.
 */
internal class TlsHelloGate {
    enum class Decision { WAIT, ALLOW, BLOCK }
    private val records = ByteArrayOutputStream()
    private val handshake = ByteArrayOutputStream()
    private var consumed = 0
    private var decision = Decision.WAIT
    fun accept(bytes: ByteArray): Decision {
        if (decision != Decision.WAIT) return decision
        if (records.size() + bytes.size > 65536) return finish(Decision.BLOCK)
        records.write(bytes)
        val wire = records.toByteArray()
        if (wire.isNotEmpty() && (wire[0].toInt() and 255) != 22) return finish(Decision.ALLOW)
        while (wire.size - consumed >= 5) {
            if ((wire[consumed].toInt() and 255) != 22 || wire[consumed + 1].toInt() != 3) return finish(Decision.BLOCK)
            val length = u16(wire, consumed + 3)
            if (length !in 1..18432) return finish(Decision.BLOCK)
            if (wire.size - consumed - 5 < length) return Decision.WAIT
            handshake.write(wire, consumed + 5, length)
            consumed += length + 5
            val h = handshake.toByteArray()
            if (h.size < 4) continue
            if (h[0].toInt() != 1) return finish(Decision.BLOCK)
            val full = 4 + ((h[1].toInt() and 255) shl 16) + u16(h, 2)
            if (full > 65536) return finish(Decision.BLOCK)
            if (h.size < full) continue
            return finish(runCatching { inspect(h.copyOf(full)) }.getOrDefault(Decision.BLOCK))
        }
        return Decision.WAIT
    }
    private fun finish(result: Decision): Decision { decision = result; return result }
    private fun inspect(h: ByteArray): Decision {
        var p = 4 + 2 + 32
        fun byte(): Int { require(p < h.size); return h[p++].toInt() and 255 }
        fun short(): Int { val hi = byte(); return (hi shl 8) or byte() }
        fun skip(n: Int) { require(n >= 0 && n <= h.size - p); p += n }
        skip(byte()) // session ID
        skip(short()) // cipher suites
        skip(byte()) // compression methods
        if (p == h.size) return Decision.ALLOW
        val extensions = short()
        require(extensions == h.size - p)
        while (p < h.size) {
            val kind = short()
            val n = short()
            require(n <= h.size - p)
            val end = p + n
            if (kind == 0) {
                val listSize = short()
                require(listSize == end - p)
                while (p < end) {
                    val type = byte()
                    val length = short()
                    require(length <= end - p)
                    if (type == 0 && DnsEgressPolicy.blockHost(String(h, p, length, Charsets.US_ASCII))) return Decision.BLOCK
                    skip(length)
                }
            } else skip(n)
        }
        return Decision.ALLOW
    }
}
