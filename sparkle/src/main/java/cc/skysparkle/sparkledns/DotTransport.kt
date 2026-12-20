package cc.skysparkle.sparkledns

import android.content.Context
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.LinkedBlockingDeque
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Exclusive, bounded lease: a hung connection must not serialize all DNS clients. */
internal class DotConnectionSlots<T : Any>(slots: List<T>) {
    // Reuse the most recently successful/used lane rather than opening every
    // idle TLS connection in round-robin order for sequential requests.
    private val available = LinkedBlockingDeque<T>(slots.size).apply { addAll(slots) }
    fun <R> withSlot(timeoutMs: Long, use: (T) -> R): R {
        if (timeoutMs <= 0) throw SocketTimeoutException("DoT budget exhausted")
        val item = try {
            available.pollFirst(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("DoT lookup interrupted")
        } ?: throw SocketTimeoutException("DoT connection slots busy")
        try {
            return use(item)
        } finally {
            check(available.offerFirst(item))
        }
    }
}

/** RFC 7858: a small number of independently leased authenticated TLS sockets.
 * No sharing of requests on a single stream, protocol downgrade or plain DNS.
 * A single wall-clock budget covers the slot, bootstrap, handshake and reply.
 */
internal const val DOT_CONNECTION_LANES = 24

internal class DotTransport(
    private val host: String,
    private val protect: (Socket) -> Boolean,
    private val addresses: (Long) -> List<InetAddress>,
    private val port: Int = 853,
    private val diagnosticStage: String = "transport",
    laneCount: Int = DOT_CONNECTION_LANES,
) : Transport {
    override val lastProtocol = "DoT"
    @Volatile private var closed = false
    private val next = AtomicInteger()
    private val lanes = List(laneCount) { Lane() }
    private val slots = DotConnectionSlots(lanes)

    private inner class Lane {
        private var socket: Socket? = null
        private var owner: Any? = null
        private var invalid = false

        @Synchronized fun begin(token: Any) {
            if (closed) throw IOException("Closed")
            owner = token
            invalid = false
        }

        @Synchronized fun ensure(token: Any) {
            if (closed || owner !== token || invalid)
                throw SocketTimeoutException("DoT connection expired or replaced")
        }

        @Synchronized fun connection(token: Any): SSLSocket? {
            ensure(token)
            return socket as? SSLSocket
        }

        @Synchronized fun attach(token: Any, value: Socket) {
            try {
                ensure(token)
                socket = value
            } catch (e: IOException) {
                runCatching { value.close() }
                throw e
            }
        }

        @Synchronized fun expire(token: Any) {
            if (owner !== token) return
            invalidate()
        }

        @Synchronized fun invalidate() {
            invalid = true
            runCatching { socket?.close() }
            socket = null
        }

        @Synchronized fun finish(token: Any, success: Boolean) {
            if (owner !== token) return
            if (!success || invalid || closed) invalidate()
            owner = null
        }
    }

    override fun query(message: ByteArray): ByteArray = query(message, DOH_REQUEST_BUDGET_MS)

    override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
        if (closed || message.size !in 12..65535) throw IOException("Invalid DoT request")
        if (timeoutMs <= 0) throw SocketTimeoutException("DoT budget exhausted")
        val started = System.nanoTime()
        val deadline = started + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        var phase = "SLOT_WAIT"
        fun remaining(): Long {
            val left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
            if (left <= 0) throw SocketTimeoutException("DoT budget exhausted")
            return left
        }
        fun socketTimeout() = remaining().coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        return try { slots.withSlot(remaining()) { lane ->
            val token = Any()
            lane.begin(token)
            var success = false
            // A write or a multi-read TLS handshake can exceed a socket's
            // individual SO_TIMEOUT. Close only this leased lane at the deadline.
            val expiry = try {
                deadlineExecutor.schedule({ lane.expire(token) }, remaining(), TimeUnit.MILLISECONDS)
            } catch (e: Exception) {
                lane.finish(token, false)
                throw e
            }
            try {
                val tls = lane.connection(token) ?: run {
                    phase = "BOOTSTRAP"
                    val ips = addresses(remaining())
                    lane.ensure(token)
                    if (ips.isEmpty()) throw IOException("No DoT bootstrap")
                    phase = "TCP_CONNECT"
                    val raw = ProtectedSocketFactory(protect).createSocket()
                    lane.attach(token, raw)
                    raw.soTimeout = socketTimeout()
                    raw.connect(InetSocketAddress(ips[Math.floorMod(next.getAndIncrement(), ips.size)], port), socketTimeout())
                    phase = "TLS_HANDSHAKE"
                    val fresh = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                        .createSocket(raw, host, port, true) as SSLSocket
                    lane.attach(token, fresh)
                    fresh.sslParameters = fresh.sslParameters.apply {
                        endpointIdentificationAlgorithm = "HTTPS"
                        serverNames = listOf(SNIHostName(host))
                    }
                    fresh.soTimeout = socketTimeout()
                    fresh.startHandshake()
                    fresh
                }
                lane.ensure(token)
                tls.soTimeout = socketTimeout()
                phase = "REQUEST"
                val out = DataOutputStream(tls.outputStream)
                out.writeShort(message.size)
                out.write(message)
                out.flush()
                tls.soTimeout = socketTimeout()
                phase = "RESPONSE"
                val input = DataInputStream(tls.inputStream)
                val length = input.readUnsignedShort()
                if (length < 12) throw IOException("Short DoT response")
                val answer = ByteArray(length)
                input.readFully(answer)
                if (u16(answer, 0) != u16(message, 0) || !DnsMessage.isResponse(answer) ||
                    DnsMessage.question(answer) != DnsMessage.question(message)) throw IOException("Unexpected DoT response")
                remaining()
                lane.ensure(token)
                success = true
                answer
            } finally {
                expiry.cancel(false)
                lane.finish(token, success)
            }
        } } catch (failure: IOException) {
            val kind = when (failure) {
                is javax.net.ssl.SSLException -> "TLS"
                is java.net.UnknownHostException -> "BOOTSTRAP"
                is InterruptedIOException -> "TIMEOUT"
                else -> "IO"
            }
            DnsDiagnosis.detail("DoT", diagnosticStage, "$phase:$kind",
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
            throw failure
        }
    }

    // Only the failed lane is discarded during a retry. A real bearer loss
    // invalidates all old physical connections, including in-flight leases.
    override fun networkLost() { lanes.forEach { it.invalidate() } }

    override fun shutdown() {
        closed = true
        networkLost()
    }

    private companion object {
        val deadlineExecutor = ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "dot-deadline").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
    }
}

// Bootstrap only the selected resolver hostname through authenticated Quad9 DoT.
// Literal IPv4 for Quad9 avoids recursion. A TTL-correct cache and one bounded
// in-flight lookup per client prevent concurrent TLS lanes from doing the same
// encrypted handshake repeatedly. Never forward a client question here.
internal class DotBootstrap(
    protect: (Socket) -> Boolean,
    private val clock: () -> Long = android.os.SystemClock::elapsedRealtime,
    private val lookupOverride: ((ByteArray, Long) -> ByteArray)? = null,
) {
    private val lock = java.util.concurrent.locks.ReentrantLock()
    private val cache = DnsCache(maxEntries = 16, maxBytes = 65536, clock = clock)
    private val networkEpoch = java.util.concurrent.atomic.AtomicLong()
    private data class RecentFailure(val host: String, val epoch: Long, val until: Long)
    // Guarded by lock. A rapid failure is shared by all waiters, not repeated
    // by each queued DNS question and its transport retry.
    private var recentFailure: RecentFailure? = null
    private val ips = listOf(
        InetAddress.getByAddress(byteArrayOf(9, 9, 9, 9)),
        InetAddress.getByAddress(byteArrayOf(149.toByte(), 112, 112, 112)),
    )
    private val resolver = DotTransport("dns.quad9.net", protect, { ips }, diagnosticStage = "bootstrap-transport", laneCount = 1)
    @Volatile private var closed = false

    fun resolve(host: String, budget: Long): List<InetAddress> {
        if (closed || budget <= 0 || !ResolverCatalog.valid(host)) throw IOException("Invalid DoT bootstrap")
        if (ResolverCatalog.key(host) == "dns.quad9.net") return ips
        val started = clock()
        val query = DnsMessage.buildQuery(host)
        fun remaining() = (budget - (clock() - started)).coerceAtLeast(0)
        cache.get(query)?.let { return listAddresses(query, it) }
        val acquired = try {
            lock.tryLock(remaining(), TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("DoT bootstrap interrupted")
        }
        if (!acquired) throw SocketTimeoutException("DoT bootstrap busy")
        try {
            if (closed || remaining() <= 0) throw SocketTimeoutException("DoT bootstrap deadline")
            cache.get(query)?.let { return listAddresses(query, it) }
            val epoch = networkEpoch.get()
            val name = ResolverCatalog.key(host)
            if (recentFailure?.let { it.host == name && it.epoch == epoch && clock() < it.until } == true)
                throw java.net.UnknownHostException("Shared encrypted bootstrap failure")
            try {
                val answer = lookupOverride?.invoke(query, remaining()) ?: resolver.query(query, remaining())
                val addresses = listAddresses(query, answer)
                if (closed || remaining() <= 0 || networkEpoch.get() != epoch)
                    throw SocketTimeoutException("DoT bootstrap expired or network changed")
                recentFailure = null
                cache.put(query, answer)
                return addresses
            } catch (failure: IOException) {
                if (!closed && networkEpoch.get() == epoch) {
                    recentFailure = RecentFailure(name, epoch, clock() + 350L)
                }
                // Do not immediately re-enter bootstrap through every data-lane
                // retry. The next lookup after the short shared gate may retry.
                if (failure is javax.net.ssl.SSLException) throw failure
                throw java.net.UnknownHostException("Encrypted bootstrap unavailable").apply { initCause(failure) }
            }
        } finally { lock.unlock() }
    }

    fun networkLost() {
        // A TTL-valid authenticated hostname answer remains usable. New
        // sockets still verify the selected DoT hostname; no stale TLS lease
        // or expired address is reused. Discard in-flight old-epoch results.
        networkEpoch.incrementAndGet()
        resolver.networkLost()
    }

    fun shutdown() {
        closed = true
        networkLost()
        resolver.shutdown()
    }
}
