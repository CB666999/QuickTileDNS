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

// Android TLS may wrap an established socket reset in SSLException.
// Only a proven I/O loss on a previously authenticated stream is retryable.
internal fun dotStreamFailure(error: javax.net.ssl.SSLException, reused: Boolean, phase: String): IOException {
    if (!reused || (phase != "REQUEST" && phase != "RESPONSE") ||
        error.javaClass != javax.net.ssl.SSLException::class.java) return error
    return when (error.cause) {
        is java.net.SocketException, is java.io.EOFException -> IOException("DoT stream disconnected", error)
        else -> error
    }
}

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
    private val handover = Any()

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

        @Synchronized fun detach(): Socket? {
            invalid = true
            val old = socket
            socket = null
            return old
        }

        fun invalidate() {
            val old = detach()
            runCatching { old?.close() }
        }

        @Synchronized fun finish(token: Any, success: Boolean) {
            if (owner !== token) return
            if (!success || invalid || closed) invalidate()
            owner = null
        }
    }

    override fun query(message: ByteArray): ByteArray = query(message, DOH_REQUEST_BUDGET_MS)

    override fun query(message: ByteArray, timeoutMs: Long): ByteArray =
        exchange(message, timeoutMs, freshConnection = false)

    override fun retryQuery(message: ByteArray, timeoutMs: Long): ByteArray =
        exchange(message, timeoutMs, freshConnection = true)

    private fun exchange(message: ByteArray, timeoutMs: Long, freshConnection: Boolean): ByteArray {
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
            // The leased lane may differ from the one that failed, especially
            // after a burst. Force the retry onto a new authenticated socket.
            if (freshConnection) lane.invalidate()
            synchronized(handover) { lane.begin(token) }
            var success = false
            var reused = false
            // A write or a multi-read TLS handshake can exceed a socket's
            // individual SO_TIMEOUT. Close only this leased lane at the deadline.
            val expiry = try {
                deadlineExecutor.schedule({ lane.expire(token) }, remaining(), TimeUnit.MILLISECONDS)
            } catch (e: Exception) {
                lane.finish(token, false)
                throw e
            }
            try {
                val cached = lane.connection(token)
                reused = cached != null
                val tls = cached ?: run {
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
                // Do not return a SERVFAIL connection to the warm pool.
                success = DnsMessage.rcode(answer) != DnsMessage.RCODE_SERVFAIL
                answer
            } catch (failure: javax.net.ssl.SSLException) {
                throw dotStreamFailure(failure, reused, phase)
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
    override fun networkLost() {
        // Retire the entire old generation before any retry can lease a lane.
        // Socket close can block or wake workers, so do it outside the gate.
        val old = synchronized(handover) { lanes.mapNotNull { it.detach() } }
        old.forEach { socket -> runCatching { socket.close() } }
    }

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
    private val lock = java.util.concurrent.locks.ReentrantLock(true)
    private val cache = DnsCache(maxEntries = 16, maxBytes = 65536, clock = clock)
    private val networkEpoch = java.util.concurrent.atomic.AtomicLong()
    private val ips = listOf(
        InetAddress.getByAddress(byteArrayOf(9, 9, 9, 9)),
        InetAddress.getByAddress(byteArrayOf(149.toByte(), 112, 112, 112)),
    )
    private val resolver = DotTransport("dns.quad9.net", protect, { ips }, diagnosticStage = "bootstrap-transport", laneCount = 1)
    @Volatile private var closed = false

    fun resolve(host: String, budget: Long): List<InetAddress> {
        if (closed || budget <= 0 || !ResolverCatalog.valid(host)) throw IOException("Invalid DoT bootstrap")
        if (ResolverCatalog.key(host) == "dns.quad9.net") return ips
        val started = System.nanoTime()
        val query = DnsMessage.buildQuery(host)
        fun remaining() = (budget - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)).coerceAtLeast(0)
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
            // The leader retries transient failures within the caller's original
            // deadline. Other lanes await the same result rather than immediately
            // returning SERVFAIL for every question after one failed handshake.
            var lastFailure: IOException? = null
            var immediateRetry = true
            while (!closed && remaining() > 0) {
                val epoch = networkEpoch.get()
                val answer = try {
                    val attemptBudget = minOf(remaining(), 1300L)
                    lookupOverride?.invoke(query, attemptBudget) ?: resolver.query(query, attemptBudget)
                } catch (failure: IOException) {
                    if (failure is javax.net.ssl.SSLException || Thread.currentThread().isInterrupted)
                        throw failure
                    lastFailure = failure
                    null
                }
                if (answer != null && !closed && remaining() > 0 && networkEpoch.get() == epoch) {
                    if (DnsMessage.rcode(answer) == DnsMessage.RCODE_SERVFAIL) {
                        lastFailure = IOException("Encrypted bootstrap returned SERVFAIL")
                    } else {
                        // An authenticated negative answer is not a transport failure.
                        val addresses = listAddresses(query, answer)
                        cache.put(query, answer)
                        return addresses
                    }
                }
                // One immediate reconnect for a lost bootstrap socket. Keep
                // pacing repeated outages, server failures and expired budgets.
                if (immediateRetry && answer == null && remaining() > 0) {
                    immediateRetry = false
                    continue
                }
                immediateRetry = false
                val pause = minOf(120L, remaining())
                if (closed || pause <= 0) break
                try {
                    Thread.sleep(pause)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw InterruptedIOException("DoT bootstrap interrupted")
                }
            }
            // Timeout stays retryable by the outer DoT transport if its overall
            // request budget still has time. Never fall back to plaintext DNS.
            throw SocketTimeoutException("Encrypted bootstrap recovery deadline").apply {
                lastFailure?.let { initCause(it) }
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
