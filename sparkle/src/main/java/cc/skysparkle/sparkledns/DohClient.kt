package cc.skysparkle.sparkledns

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.os.SystemClock
import okhttp3.ConnectionPool
import okhttp3.Call
import okhttp3.Connection
import okhttp3.EventListener
import okhttp3.Handshake
import okhttp3.Response
import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.io.InterruptedIOException
import java.net.Inet4Address
import java.net.UnknownHostException
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.Proxy
import javax.net.SocketFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

private const val DNS_MESSAGE = "application/dns-message"
private const val MAX_DNS_SIZE = 65535
private const val TAG = "SkysparkleDNS"
internal const val DOH_REQUEST_BUDGET_MS = 4500L
private const val DOH_FIRST_ATTEMPT_MS = 3200L
// Extra DoT attempts after a lost stream, within the unchanged request budget.
private val DOT_STREAM_RETRY_PAUSES_MS = longArrayOf(100L, 250L, 500L, 1000L)
private const val DOT_STREAM_RETRY_MIN_LEFT_MS = 500L

/** Leave enough of the unchanged Android DNS deadline for a new authenticated
 * path when the pooled socket stalls or a known alternate IPv4 route exists. */
internal fun dohFirstAttemptBudget(remaining: Long, warm: Boolean, alternate: Boolean): Long =
    if (remaining < 3000L) remaining else minOf(remaining, when {
        warm -> 1800L
        alternate -> 2200L
        else -> DOH_FIRST_ATTEMPT_MS
    })

internal class DohResponseException(message: String) : IOException(message)
internal enum class DohAttemptPhase { START, BOOTSTRAP, TCP_CONNECT, TLS_HANDSHAKE, SOCKET_ACQUIRED,
    REQUEST, RESPONSE_HEADERS, RESPONSE_BODY, COMPLETE }
internal enum class DohAttemptFailure { TIMEOUT, TLS, BOOTSTRAP, RESPONSE, IO }

internal fun classifyDohFailure(failure: IOException): DohAttemptFailure = when (failure) {
    is javax.net.ssl.SSLException -> DohAttemptFailure.TLS
    is UnknownHostException -> DohAttemptFailure.BOOTSTRAP
    is DohResponseException -> DohAttemptFailure.RESPONSE
    is InterruptedIOException -> DohAttemptFailure.TIMEOUT
    else -> DohAttemptFailure.IO
}

internal fun rotateDohPath(failure: DohAttemptFailure): Boolean =
    failure == DohAttemptFailure.TIMEOUT || failure == DohAttemptFailure.IO

// Select the encrypted transport once. No system resolver or protocol downgrade.
class DohClient(
    context: Context,
    provider: DohProvider,
    // Same resolver over HTTPS, used only after a DoT failure (null = off).
    fallback: DohProvider? = null,
    protectSocket: (Socket) -> Boolean = { DohVpnService.protectUpdate(it) },
) {
    // Keep the historical class name for the service and app compatibility.
    // No HTTP DNS transport can be constructed in the DoT-only release.
    private val bootstrap = lazy { DotBootstrap(protectSocket) }
    private val transport = lazy<Transport> {
        if (!provider.isDot) throw IOException("Only DNS-over-TLS is supported")
        DotTransport(provider.name, protectSocket, { budget ->
            bootstrap.value.resolve(provider.name, budget)
        })
    }
    private val closed = AtomicBoolean(false)
    private val released = AtomicBoolean(false)
    private val fallbackTransport = fallback?.let { doh ->
        lazy { DohHttpsTransport(doh, protectSocket) { host, budget -> bootstrap.value.resolve(host, budget) } }
    }

    val hasFallback: Boolean get() = fallbackTransport != null
    val fallbackName: String? = fallback?.name
    val fallbackHost: String? = fallback?.url?.let(::urlHost)

    /** Learn the DoH host address in the background while DoT still works. */
    /** Fresh DoT connection on a data lane with a long budget; it stays pooled. */
    fun warmDot(message: ByteArray, budgetMs: Long): ByteArray {
        if (closed.get()) throw IOException("Client closed")
        return transport.value.retryQuery(message, budgetMs)
    }

    /** Emergency HTTPS connection with a long budget; HTTP/2 keeps it pooled. */
    fun warmFallback(message: ByteArray, budgetMs: Long): ByteArray {
        val doh = fallbackTransport ?: throw IOException("No emergency path")
        if (closed.get()) throw IOException("Client closed")
        return doh.value.query(message, budgetMs)
    }

    fun prewarmFallback() {
        if (!closed.get()) fallbackTransport?.value?.prewarm()
    }

    /** DoH to the same resolver after DoT failed; never plain DNS. */
    fun queryFallback(message: ByteArray, budgetMs: Long): ByteArray {
        if (closed.get()) throw IOException("Client closed")
        val doh = fallbackTransport?.value ?: throw IOException("No DoH fallback configured")
        return doh.query(message, budgetMs)
    }

    val lastProtocol: String? get() = if (transport.isInitialized()) transport.value.lastProtocol else null

    fun query(message: ByteArray): ByteArray = query(message, DOH_REQUEST_BUDGET_MS)

    fun query(message: ByteArray, budgetMs: Long): ByteArray = execute(message, budgetMs, false, false)

    fun probe(message: ByteArray, fresh: Boolean): ByteArray =
        execute(message, DOH_REQUEST_BUDGET_MS, true, fresh)

    private fun execute(message: ByteArray, budgetMs: Long, probe: Boolean, fresh: Boolean): ByteArray {
        val started = SystemClock.elapsedRealtime()
        if (closed.get()) throw IOException("Client closed")
        val active = transport.value
        // shutdown() may have run while the transport was being built
        if (closed.get()) {
            release()
            throw IOException("Client closed")
        }
        // The DoT query and retry share one end-to-end DNS deadline.
        val body = queryDohWithBudget(active, message, budgetMs - (SystemClock.elapsedRealtime() - started),
            SystemClock::elapsedRealtime, closed::get, probe, fresh)
        if (!DnsMessage.isResponse(body) || message.size < 12 ||
            DnsMessage.question(body) != DnsMessage.question(message)
        ) throw DohResponseException("Invalid DNS response")
        return DnsMessage.withId(body, message)
    }

    fun onPhysicalNetworkLost() = onPhysicalNetworkLost(PhysicalPathLoss.ALL)

    internal fun onPhysicalNetworkLost(loss: PhysicalPathLoss) {
        if (!closed.get()) {
            if (transport.isInitialized()) transport.value.networkLost(loss)
            if (bootstrap.isInitialized()) bootstrap.value.networkLost(loss)
            // Pooled HTTPS sockets of the emergency path belong to the old network.
            fallbackTransport?.takeIf { it.isInitialized() }?.value?.close()
        }
    }

    fun shutdown() {
        closed.set(true)
        fallbackTransport?.takeIf { it.isInitialized() }?.value?.close()
        if (transport.isInitialized()) release()
    }

    private fun release() {
        if (released.compareAndSet(false, true)) {
            transport.value.shutdown()
            if (bootstrap.isInitialized()) bootstrap.value.shutdown()
        }
    }

}

internal interface Transport {
    val lastProtocol: String?
    fun query(message: ByteArray): ByteArray
    fun query(message: ByteArray, timeoutMs: Long): ByteArray = query(message)
    /** Transport-specific first attempt within the shared monotonic deadline. */
    fun firstAttemptBudget(remaining: Long): Long = minOf(remaining, DOH_FIRST_ATTEMPT_MS)
    /** Discard unusable idle connections without changing the configured resolver. */
    fun retryQuery(message: ByteArray, timeoutMs: Long): ByteArray = query(message, timeoutMs)
    fun probeQuery(message: ByteArray, timeoutMs: Long, fresh: Boolean): ByteArray =
        if (fresh) retryQuery(message, timeoutMs) else query(message, timeoutMs)
    fun prepareRetry() = Unit
    fun networkLost() = Unit
    fun networkLost(loss: PhysicalPathLoss) { if (loss.all) networkLost() }
    fun shutdown()
}

internal fun queryEncryptedWithRetry(active: Transport, message: ByteArray, closed: () -> Boolean): ByteArray {
    if (closed()) throw IOException("Client closed")
    return try {
        active.query(message)
    } catch (failure: IOException) {
        if (closed() || failure is javax.net.ssl.SSLException || failure is UnknownHostException ||
            failure is DohResponseException) throw failure
        // A timed-out HTTP/2 stream may leave a pooled connection apparently usable.
        // Retry through the same authenticated resolver, but not through that idle socket.
        active.prepareRetry()
        if (closed()) throw IOException("Client closed")
        active.query(message)
    }
}

/** Bound an ordinary encrypted lookup and its single retry by one monotonic budget.
 * A late answer must not start another full-length request.
 */
internal fun queryDohWithBudget(
    active: Transport, message: ByteArray, budgetMs: Long,
    clock: () -> Long, closed: () -> Boolean,
): ByteArray = queryDohWithBudget(active, message, budgetMs, clock, closed, false, false)

internal fun queryDohWithBudget(
    active: Transport, message: ByteArray, budgetMs: Long,
    clock: () -> Long, closed: () -> Boolean,
    probe: Boolean, freshProbe: Boolean,
): ByteArray {
    val started = clock()
    fun remaining() = budgetMs - (clock() - started)
    fun attempt(cap: Long, retry: Boolean = false): ByteArray {
        if (closed()) throw IOException("Client closed")
        val left = minOf(remaining(), cap)
        if (left <= 0) throw SocketTimeoutException("DNS budget exhausted")
        val answer = if (probe) active.probeQuery(message, left, freshProbe || retry)
            else if (retry) active.retryQuery(message, left) else active.query(message, left)
        if (remaining() <= 0) throw SocketTimeoutException("DNS budget exhausted")
        if (closed()) throw IOException("Client closed")
        return answer
    }
    val answer = try {
        attempt(active.firstAttemptBudget(remaining()))
    } catch (failure: IOException) {
        if (closed() || failure is javax.net.ssl.SSLException || failure is UnknownHostException ||
            failure is DohResponseException ||
            Thread.currentThread().isInterrupted || remaining() <= 0) throw failure
        // Local admission did not send a DNS query. Re-enter fairly once
        // within the original time budget without forcing a fresh TLS socket.
        // Do not record this as a successful transport retry.
        if (failure is DotAdmissionTimeout || failure is DotEndpointUnavailable) {
            val recovered = attempt(Long.MAX_VALUE)
            if (active.lastProtocol == "DoT")
                DnsDiagnosis.detail("DoT", "local-admission-recovery", "RECOVERED", clock() - started)
            return recovered
        }
        active.prepareRetry()
        var extra = 0
        var retried: ByteArray
        while (true) {
            try {
                retried = attempt(Long.MAX_VALUE, retry = true)
                break
            } catch (again: IOException) {
                // A short burst of closed DoT streams can hit both attempts. Try
                // again only for a lost stream, with growing pauses, inside the
                // same deadline. Timeouts, TLS and connect errors stay final.
                val pause = DOT_STREAM_RETRY_PAUSES_MS.getOrNull(extra++)
                if (pause == null || probe || active.lastProtocol != "DoT" || closed() ||
                    dotFailureCategory(again) !in setOf("EOF", "SOCKET_IO") ||
                    remaining() <= pause + DOT_STREAM_RETRY_MIN_LEFT_MS) throw again
                try {
                    Thread.sleep(pause)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw InterruptedIOException("DNS retry interrupted")
                }
                active.prepareRetry()
            }
        }
        // The retry delivered a validated transport response within the shared
        // deadline. DNS reply errors (such as SERVFAIL) remain separately counted.
        if (active.lastProtocol == "DoT")
            DnsDiagnosis.detail("DoT", "transport-recovery", "RECOVERED", clock() - started)
        return retried
    }
    // A validated SERVFAIL is a DNS response, not a damaged TLS connection.
    // Forward it as-is. Repeating every negative response amplifies bursts and
    // can starve unrelated lookups; the service checks resolver health separately.
    return answer
}

/** A stale multiplexed HTTP/2 socket can be busy, so evictAll() alone is
 * insufficient: subsequent calls can still reuse it. Retire the entire generation
 * while allowing existing calls to complete; evict their idle sockets on completion.
 */
internal class ConnectionGenerations<T : Any>(
    private val create: () -> T,
    private val evictIdle: (T) -> Unit,
) {
    private var current: T? = create()

    @Synchronized fun acquire(): T = current ?: throw IOException("Client closed")

    @Synchronized fun rotate() {
        val old = current ?: return
        current = create()
        evictIdle(old)
    }

    /** Concurrent failed calls from the same retired pool must not continually
     * replace a fresh, healthy pool while other lookups are reconnecting. */
    @Synchronized fun rotateIfCurrent(used: T, beforeRotate: () -> Unit = {}): Boolean {
        if (used !== current) return false
        beforeRotate()
        rotate()
        return true
    }

    @Synchronized fun finished(used: T) {
        if (used !== current) evictIdle(used)
    }

    @Synchronized fun close() {
        val old = current ?: return
        current = null
        evictIdle(old)
    }
}

// Use literal IPv4 for known servers. For other HTTPS hosts ask only the
// protected Quad9 bootstrap resolver for that host, never for a client query.
internal class BootstrapDns(
    private val ips: List<String>,
    private val expectedHost: String? = null,
    private val encryptedLookup: ((String) -> List<InetAddress>)? = null
) : Dns {
    private val addresses by lazy {
        ips.mapNotNull { ip ->
            val parts = ip.split('.')
            if (parts.size != 4 || parts.any { it.isEmpty() || it.any { c -> c !in '0'..'9' } || (it.toIntOrNull() ?: -1) !in 0..255 }) null
            else InetAddress.getByAddress(parts.map { it.toInt().toByte() }.toByteArray()) as? Inet4Address
        }
    }

    private val firstAddress = AtomicInteger(0)

    fun hasAlternate() = addresses.size > 1

    /** Rotate only the validated literal IPv4 addresses for this exact
     * hostname; never change TLS identity or DNS provider. */
    fun rotateAfterFailure() {
        val count = addresses.size
        if (count > 1) firstAddress.updateAndGet { (it + 1) % count }
    }

    override fun lookup(hostname: String): List<InetAddress> {
        if (expectedHost != null && !hostname.equals(expectedHost, ignoreCase = true))
            throw UnknownHostException("Unexpected bootstrap hostname")
        if (addresses.isNotEmpty()) {
            val first = firstAddress.get() % addresses.size
            return if (first == 0) addresses else addresses.drop(first) + addresses.take(first)
        }
        // Explicit but invalid legacy addresses are not silently replaced.
        if (ips.isNotEmpty() || encryptedLookup == null || !ResolverCatalog.valid(hostname))
            throw UnknownHostException("No valid IPv4 bootstrap address")
        val resolved = try {
            encryptedLookup.invoke(hostname)
        } catch (e: IOException) {
            throw UnknownHostException("Encrypted bootstrap failed").apply { initCause(e) }
        }
        return resolved.filterIsInstance<Inet4Address>()
            .filter { !it.isAnyLocalAddress && !it.isLoopbackAddress && !it.isMulticastAddress &&
                (it.address[0].toInt() and 255) in 1..223 }
            .distinct().take(8).ifEmpty { throw UnknownHostException("No usable IPv4 bootstrap answer") }
    }
}

// Protect before connect; never allow a failed protection attempt to escape the tunnel.
internal class ProtectedSocketFactory(private val protect: (Socket) -> Boolean) : SocketFactory() {
    override fun createSocket(): Socket = Socket(Proxy.NO_PROXY).also { socket ->
        try {
            // Android may allocate the OS descriptor lazily. Bind an ephemeral local port
            // before protect(), while the socket is still disconnected and has sent no data.
            socket.bind(java.net.InetSocketAddress(0))
            if (!protect(socket)) throw IOException("VPN socket protection failed")
        } catch (e: Exception) {
            runCatching { socket.close() }
            throw e
        }
    }
    override fun createSocket(host: String, port: Int): Socket = throw IOException("Hostname socket forbidden")
    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket = throw IOException("Hostname socket forbidden")
    override fun createSocket(host: InetAddress, port: Int): Socket = throw IOException("Use unconnected protected socket")
    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket = throw IOException("Use unconnected protected socket")
}

