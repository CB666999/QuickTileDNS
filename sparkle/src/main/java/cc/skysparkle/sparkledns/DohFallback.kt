package cc.skysparkle.sparkledns

import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/**
 * Emergency path while the selected DNS-over-TLS resolver closes or ignores
 * every connection: the same resolver over DNS-over-HTTPS (RFC 8484). The
 * primary transport stays DoT; this path is only used after a DoT failure,
 * stays encrypted and authenticated, and never falls back to plain DNS.
 */
object DohFallbackPlan {
    private const val LABEL = "DoH-Notfallweg"

    /**
     * [ownUrl] wins when it is a valid HTTPS URL. Otherwise the documented
     * DoH endpoint of the same resolver, or the RFC 8484 default path on the
     * same host for resolvers that are not in the catalog.
     */
    fun provider(dotHost: String, ownUrl: String = ""): DohProvider? {
        val own = ownUrl.trim()
        if (own.isNotEmpty()) validOwn(own)?.let { return it }
        if (!ResolverCatalog.valid(dotHost)) return null
        ResolverCatalog.standard(dotHost)?.let { return it }
        val host = ResolverCatalog.key(dotHost)
        return DohProvider("fallback:$host", host, "https://$host/dns-query")
    }

    fun validOwn(url: String): DohProvider? {
        val parsed = url.trim().toHttpUrlOrNull()
        // Well-known public DoH hosts get fixed addresses, so an own fallback to
        // a second provider works even while the primary resolver (also used
        // for bootstrap) refuses this client.
        val ips = parsed?.host?.lowercase()?.let { KNOWN_DOH_ADDRESSES[it] }.orEmpty()
        return ResolverCatalog.independent(CustomServer("fallback", url.trim(), ips.joinToString(","), label = LABEL))
            ?.takeIf { it.url.toHttpUrlOrNull()?.port == 443 }
    }

    // Published anycast addresses of public DoH services (IPv4 only).
    private val KNOWN_DOH_ADDRESSES = mapOf(
        "dns.quad9.net" to listOf("9.9.9.9", "149.112.112.112"),
        "dns11.quad9.net" to listOf("9.9.9.11", "149.112.112.11"),
        "cloudflare-dns.com" to listOf("1.1.1.1", "1.0.0.1"),
        "security.cloudflare-dns.com" to listOf("1.1.1.2", "1.0.0.2"),
        "dns.google" to listOf("8.8.8.8", "8.8.4.4"),
        "dns.adguard-dns.com" to listOf("94.140.14.14", "94.140.15.15"),
        "dns.mullvad.net" to listOf("194.242.2.2"),
        "base.dns.mullvad.net" to listOf("194.242.2.4"),
    )
}

private val DNS_MESSAGE = "application/dns-message".toMediaType()
private const val DOH_MAX_RESPONSE = 65_535L

/** RFC 8484 POST over sockets that bypass the VPN, with the system trust store. */
internal class DohHttpsTransport(
    private val provider: DohProvider,
    protect: (Socket) -> Boolean,
    private val resolveHost: (String, Long) -> List<InetAddress>,
) {
    private val host = requireNotNull(provider.url.toHttpUrlOrNull()?.takeIf { it.isHttps }) {
        "DoH fallback requires an HTTPS URL"
    }.host
    private val literal = provider.bootstrap.mapNotNull { ip -> literalIpv4(ip) }
    private val pool = ConnectionPool(2, 30, TimeUnit.SECONDS)
    private val client: OkHttpClient = Http.client.newBuilder()
        .proxy(Proxy.NO_PROXY)
        .socketFactory(ProtectedSocketFactory(protect))
        .dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> = addresses(hostname)
        })
        .connectionPool(pool)
        .protocols(listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .cache(null)
        .build()

    fun query(message: ByteArray, budgetMs: Long): ByteArray {
        if (budgetMs <= 0) throw java.net.SocketTimeoutException("No DoH budget left")
        val request = Request.Builder().url(provider.url)
            .header("Accept", "application/dns-message")
            .post(message.toRequestBody(DNS_MESSAGE))
            .build()
        val call = client.newCall(request)
        call.timeout().timeout(budgetMs, TimeUnit.MILLISECONDS)
        call.execute().use { response ->
            if (response.code != 200) throw DohResponseException("DoH HTTP ${response.code}")
            val type = response.header("Content-Type")?.substringBefore(';')?.trim()
            if (!type.equals("application/dns-message", ignoreCase = true))
                throw DohResponseException("DoH content type")
            val source = response.body.source()
            if (source.request(DOH_MAX_RESPONSE + 1)) throw DohResponseException("DoH response too large")
            return validDohAnswer(message, source.readByteArray())
        }
    }

    // Last good resolution of the DoH host; used when bootstrap fails during an outage.
    @Volatile private var remembered: List<InetAddress> = emptyList()

    internal fun addresses(hostname: String): List<InetAddress> {
        if (!hostname.equals(host, ignoreCase = true)) throw UnknownHostException("Only the DoH host")
        if (literal.isNotEmpty()) return literal
        val fresh = runCatching { resolveHost(hostname, 2_500L).filter { it.address.size == 4 } }.getOrDefault(emptyList())
        if (fresh.isNotEmpty()) { remembered = fresh; return fresh }
        return remembered.ifEmpty { throw UnknownHostException("No IPv4 address for DoH host") }
    }

    /** Resolve the DoH host while DoT still works, so an outage can use it. */
    fun prewarm() {
        if (literal.isEmpty()) runCatching { addresses(host) }
    }

    fun close() {
        pool.evictAll()
    }

    private fun literalIpv4(ip: String): InetAddress? {
        val parts = ip.split('.')
        if (parts.size != 4) return null
        val bytes = parts.map { it.toIntOrNull()?.takeIf { n -> n in 0..255 } ?: return null }
        return InetAddress.getByAddress(host, ByteArray(4) { bytes[it].toByte() })
    }
}

/** The answer must be a DNS response to exactly this question. */
internal fun validDohAnswer(query: ByteArray, body: ByteArray): ByteArray {
    if (body.size < 12 || !DnsMessage.isResponse(body) || query.size < 12 ||
        DnsMessage.question(body) != DnsMessage.question(query)) throw DohResponseException("DoH invalid answer")
    return DnsMessage.withId(body, query)
}

/**
 * As soon as DoT fails, ask DoH first for [activeMs]: during an outage new
 * lookups must not queue behind the dead DoT path until their deadline. Every
 * further DoT failure extends the window; an authenticated DoT answer (query
 * or recovery probe) ends it at once.
 */
internal class DohFallbackState(
    private val clock: () -> Long,
    private val activeMs: Long = 60_000L,
) {
    @Volatile private var until = 0L

    @Volatile private var lastAnswer = Long.MIN_VALUE

    fun active(): Boolean = clock() < until
    fun dotFailed() { until = clock() + activeMs }
    fun dotWorks() { until = 0L }
    fun answered() { lastAnswer = clock() }
    /** DoT fails but the emergency path answered within the last 15 s. */
    fun carrying(): Boolean = active() && lastAnswer != Long.MIN_VALUE && clock() - lastAnswer < 15_000L
}

/**
 * Leak/DNSSEC test pages send hundreds of queries within seconds, which a
 * public resolver may answer by refusing this client for a minute. Only
 * test-page questions are paced; everything else is never limited.
 */
internal class TestQueryPacer(
    private val clock: () -> Long,
    private val perSecond: Double = 15.0,
    private val burst: Double = 40.0,
) {
    private var tokens = burst
    private var last = Long.MIN_VALUE
    @Synchronized fun allow(): Boolean {
        val now = clock()
        if (last != Long.MIN_VALUE) tokens = minOf(burst, tokens + (now - last).coerceAtLeast(0) * perSecond / 1000.0)
        last = now
        if (tokens < 1.0) return false
        tokens -= 1.0
        return true
    }
}

/** Bounded diagnosis label for a failed DoH attempt, e.g. HTTP_503 or CONTENT_TYPE. */
internal fun dohFailureLabel(failure: Exception): String = when (failure) {
    is DohResponseException -> failure.message.orEmpty().removePrefix("DoH ").uppercase()
        .replace(Regex("[^A-Z0-9]+"), "_").trim('_').take(24).ifEmpty { "RESPONSE" }
    is javax.net.ssl.SSLException -> "TLS"
    is UnknownHostException -> "BOOTSTRAP"
    is java.io.InterruptedIOException -> "TIMEOUT"
    else -> "IO"
}

internal fun urlHost(url: String): String =
    url.substringAfter("://").substringBefore('/').substringBefore(':').trimEnd('.').lowercase(java.util.Locale.ROOT)

/** Registrable part of a resolver host, e.g. quad9.net or cloudflare-dns.com. */
internal fun operatorDomain(host: String): String = host.trimEnd('.').split('.').takeLast(2).joinToString(".")

/**
 * True when the emergency DoH host belongs to another operator than the
 * primary resolver. Its answers then must not outlive the outage.
 */
internal fun foreignFallback(primaryUrl: String, fallbackHost: String?): Boolean =
    fallbackHost != null && operatorDomain(urlHost(primaryUrl)) != operatorDomain(fallbackHost)

// Seconds an answer of another operator may be cached and handed to apps.
internal const val FOREIGN_FALLBACK_MAX_TTL = 30

/**
 * On a slow mobile link a TCP+TLS setup can take longer than one DNS request
 * may wait. A request then aborts the setup and the next one starts from
 * zero, so nothing ever gets through. A warm-up runs the setup once in the
 * background with a longer budget; the finished connection stays pooled for
 * the next requests. At most one at a time and one per [minIntervalMs].
 */
internal class WarmUpGate(private val clock: () -> Long, private val minIntervalMs: Long = WARM_UP_INTERVAL_MS) {
    private var running = false
    private var last = Long.MIN_VALUE
    @Synchronized fun tryStart(): Boolean {
        val now = clock()
        if (running || (last != Long.MIN_VALUE && now - last < minIntervalMs)) return false
        running = true
        last = now
        return true
    }
    @Synchronized fun done() { running = false }
}

internal const val WARM_UP_BUDGET_MS = 10_000L
internal const val WARM_UP_INTERVAL_MS = 10_000L

internal fun createWarmUpExecutor() = java.util.concurrent.ThreadPoolExecutor(
    0, 2, 30L, java.util.concurrent.TimeUnit.SECONDS,
    java.util.concurrent.SynchronousQueue(),
    { r -> Thread(r, "dns-warm-up").apply { isDaemon = true } },
    java.util.concurrent.ThreadPoolExecutor.DiscardPolicy(),
)
