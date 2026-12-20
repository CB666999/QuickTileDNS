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

/** Fixed phase names only, never host, URL, IP, query or exception text. */
private class DohAttemptTrace : EventListener() {
    @Volatile var phase = DohAttemptPhase.START
        private set
    override fun dnsStart(call: Call, domainName: String) { phase = DohAttemptPhase.BOOTSTRAP }
    override fun connectStart(call: Call, inetSocketAddress: InetSocketAddress, proxy: Proxy) {
        phase = DohAttemptPhase.TCP_CONNECT
    }
    override fun secureConnectStart(call: Call) { phase = DohAttemptPhase.TLS_HANDSHAKE }
    override fun secureConnectEnd(call: Call, handshake: Handshake?) { phase = DohAttemptPhase.SOCKET_ACQUIRED }
    override fun connectionAcquired(call: Call, connection: Connection) { phase = DohAttemptPhase.SOCKET_ACQUIRED }
    override fun requestHeadersStart(call: Call) { phase = DohAttemptPhase.REQUEST }
    override fun requestBodyEnd(call: Call, byteCount: Long) { phase = DohAttemptPhase.RESPONSE_HEADERS }
    override fun responseHeadersEnd(call: Call, response: Response) { phase = DohAttemptPhase.RESPONSE_BODY }
    override fun responseBodyEnd(call: Call, byteCount: Long) { phase = DohAttemptPhase.COMPLETE }
}

// Select the encrypted transport once. No system resolver or protocol downgrade.
class DohClient(context: Context, provider: DohProvider, protectSocket: (Socket) -> Boolean = { DohVpnService.protectUpdate(it) }) {
    private val appContext = context.applicationContext
    private val transport = lazy<Transport> {
        if (provider.isDot) DotTransport(provider.name, protectSocket, { budget ->
            bootstrapResolver(appContext, provider.name, protectSocket, budget)
        }) else OkHttpTransport(appContext, provider, protectSocket)
    }
    private val closed = AtomicBoolean(false)
    private val released = AtomicBoolean(false)

    val lastProtocol: String? get() = if (transport.isInitialized()) transport.value.lastProtocol else null

    fun query(message: ByteArray): ByteArray = query(message, DOH_REQUEST_BUDGET_MS)

    fun query(message: ByteArray, budgetMs: Long): ByteArray {
        val started = SystemClock.elapsedRealtime()
        if (closed.get()) throw IOException("Client closed")
        val active = transport.value
        // shutdown() may have run while the transport was being built
        if (closed.get()) {
            release()
            throw IOException("Client closed")
        }
        // Both encrypted protocols share the same end-to-end DNS deadline.
        val body = queryDohWithBudget(active, message, budgetMs - (SystemClock.elapsedRealtime() - started),
            SystemClock::elapsedRealtime, closed::get)
        if (!DnsMessage.isResponse(body) || message.size < 12 ||
            DnsMessage.question(body) != DnsMessage.question(message)
        ) throw DohResponseException("Invalid DNS response")
        return DnsMessage.withId(body, message)
    }

    fun onPhysicalNetworkLost() {
        if (!closed.get() && transport.isInitialized()) transport.value.networkLost()
    }

    fun shutdown() {
        closed.set(true)
        if (transport.isInitialized()) release()
    }

    private fun release() {
        if (released.compareAndSet(false, true)) transport.value.shutdown()
    }

}

internal interface Transport {
    val lastProtocol: String?
    fun query(message: ByteArray): ByteArray
    fun query(message: ByteArray, timeoutMs: Long): ByteArray = query(message)
    /** Transport-specific first attempt within the shared monotonic deadline. */
    fun firstAttemptBudget(remaining: Long): Long = minOf(remaining, DOH_FIRST_ATTEMPT_MS)
    /** Discard unusable idle connections without changing the configured resolver. */
    fun prepareRetry() = Unit
    fun networkLost() = Unit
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
): ByteArray {
    val started = clock()
    fun remaining() = budgetMs - (clock() - started)
    fun attempt(cap: Long): ByteArray {
        if (closed()) throw IOException("Client closed")
        val left = minOf(remaining(), cap)
        if (left <= 0) throw SocketTimeoutException("DNS budget exhausted")
        val answer = active.query(message, left)
        if (remaining() <= 0) throw SocketTimeoutException("DNS budget exhausted")
        if (closed()) throw IOException("Client closed")
        return answer
    }
    return try {
        attempt(active.firstAttemptBudget(remaining()))
    } catch (failure: IOException) {
        if (closed() || failure is javax.net.ssl.SSLException || failure is UnknownHostException ||
            failure is DohResponseException || remaining() <= 0) throw failure
        active.prepareRetry()
        attempt(Long.MAX_VALUE)
    }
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

private class OkHttpTransport(context: Context, private val provider: DohProvider, protectSocket: (Socket) -> Boolean) : Transport {

    private val url by lazy { provider.url.toHttpUrl() }

    // All generations share cancellation, but never share a retired pool.
    private val dispatcher = okhttp3.Dispatcher()
    private val stopped = AtomicBoolean(false)
    private val bootstrap = BootstrapDns(
        provider.bootstrap.ifEmpty { ResolverCatalog.knownHttpsBootstrap(url.host) },
        expectedHost = url.host,
        encryptedLookup = { host -> bootstrapResolver(context, host, protectSocket) }
    )

    private val template = Http.client.newBuilder()
        .dispatcher(dispatcher)
        .dns(bootstrap)
        .eventListenerFactory { call -> call.request().tag(DohAttemptTrace::class.java) ?: EventListener.NONE }
        .socketFactory(ProtectedSocketFactory(protectSocket))
        .proxy(Proxy.NO_PROXY)
        .followRedirects(false)
        .followSslRedirects(false)
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .callTimeout(8, TimeUnit.SECONDS)
        .build()

    private class Generation(val pool: ConnectionPool, val client: okhttp3.OkHttpClient)
    private val generations = ConnectionGenerations(
        create = {
            val pool = ConnectionPool()
            Generation(pool, template.newBuilder().connectionPool(pool).build())
        },
        evictIdle = { generation: Generation -> generation.pool.evictAll() },
    )

    // Pooled connections still belong to the previous network after a switch between Wi-Fi and
    // mobile data, and lookups over them can hang until the timeout. Drop them whenever the default
    // network changes.
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        private var current: Network? = null

        override fun onAvailable(network: Network) {
            if (current != null && current != network) generations.rotate()
            current = network
        }

        override fun onLost(network: Network) {
            if (network != current) return
            current = null
            generations.rotate()
        }
    }
    private val watchingNetwork =
        connectivity != null && runCatching { connectivity.registerDefaultNetworkCallback(networkCallback) }.isSuccess

    private val physicalCallback = object : ConnectivityManager.NetworkCallback() {
        // Registration replays existing networks, and availability of another
        // physical transport does not invalidate working authenticated sockets.
        override fun onLost(network: Network) { generations.rotate() }
    }
    private val watchingPhysical = connectivity != null && runCatching {
        connectivity.registerNetworkCallback(android.net.NetworkRequest.Builder()
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), physicalCallback)
    }.isSuccess

    @Volatile
    override var lastProtocol: String? = null

    override fun firstAttemptBudget(remaining: Long): Long =
        dohFirstAttemptBudget(remaining, generations.acquire().pool.connectionCount() > 0, bootstrap.hasAlternate())

    override fun query(message: ByteArray): ByteArray = query(message, DOH_REQUEST_BUDGET_MS)

    override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
        if (timeoutMs <= 0) throw SocketTimeoutException("DNS budget exhausted")
        val trace = DohAttemptTrace()
        val started = SystemClock.elapsedRealtime()
        val request = Request.Builder()
            .url(url)
            .tag(DohAttemptTrace::class.java, trace)
            .header("Accept", DNS_MESSAGE)
            .post(message.toRequestBody(MEDIA_TYPE))
            .build()

        val generation = generations.acquire()
        try {
            val call = generation.client.newCall(request)
            call.timeout().timeout(timeoutMs, TimeUnit.MILLISECONDS)
            call.execute().use { response ->
                lastProtocol = response.protocol.toString()
                if (response.header("Content-Type")?.substringBefore(';')?.trim()?.lowercase() != DNS_MESSAGE) throw DohResponseException("Expected DNS response")
                if (!response.isSuccessful) throw DohResponseException("HTTP response rejected")
                val body = response.body ?: throw DohResponseException("Empty response")
                if (body.contentLength() > MAX_DNS_SIZE) throw DohResponseException("Response too large")
                // Without Content-Length the size is only known while reading: stop one byte past the limit
                val source = body.source()
                source.request(MAX_DNS_SIZE + 1L)
                if (source.buffer.size > MAX_DNS_SIZE) throw DohResponseException("Response too large")
                return source.buffer.readByteArray()
            }
        } catch (failure: IOException) {
            val kind = classifyDohFailure(failure)
            DnsDiagnosis.detail("DoH", "transport", "${trace.phase.name}:${kind.name}",
                SystemClock.elapsedRealtime() - started)
            // An authenticated HTTP rejection is not a broken socket. Retrying
            // it immediately or discarding healthy pooled connections can amplify
            // throttling. On a real path failure, rotate once for the used
            // generation and prefer the next configured IPv4 IP. TLS/bootstrap
            // errors still propagate without downgrade.
            if (!stopped.get() && rotateDohPath(kind) &&
                generations.rotateIfCurrent(generation) { bootstrap.rotateAfterFailure() }) {
                DnsDiagnosis.detail("DoH", "transport", "PATH_ROTATED", null)
            }
            throw failure
        } finally {
            generations.finished(generation)
        }
    }

    // query() already retired the failed generation before the retry.
    override fun prepareRetry() = Unit

    override fun shutdown() {
        stopped.set(true)
        if (watchingNetwork) runCatching { connectivity?.unregisterNetworkCallback(networkCallback) }
        if (watchingPhysical) runCatching { connectivity?.unregisterNetworkCallback(physicalCallback) }
        generations.close()
        dispatcher.cancelAll()
    }

    private companion object {
        val MEDIA_TYPE = DNS_MESSAGE.toMediaType()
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
