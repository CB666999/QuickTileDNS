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
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Exclusive, bounded lease: a hung connection must not serialize all DNS clients. */
internal class DotConnectionSlots<T : Any>(slots: List<T>) {
    private val available = ArrayBlockingQueue<T>(slots.size).apply { addAll(slots) }
    fun <R> withSlot(timeoutMs: Long, use: (T) -> R): R {
        if (timeoutMs <= 0) throw SocketTimeoutException("DoT budget exhausted")
        val item = try {
            available.poll(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("DoT lookup interrupted")
        } ?: throw SocketTimeoutException("DoT connection slots busy")
        try {
            return use(item)
        } finally {
            check(available.offer(item))
        }
    }
}

/** RFC 7858: a small number of independently leased authenticated TLS sockets.
 * No sharing of requests on a single stream, protocol downgrade or plain DNS.
 * A single wall-clock budget covers the slot, bootstrap, handshake and reply.
 */
internal class DotTransport(
    private val host: String,
    private val protect: (Socket) -> Boolean,
    private val addresses: (Long) -> List<InetAddress>,
    private val port: Int = 853
) : Transport {
    override val lastProtocol = "DoT"
    @Volatile private var closed = false
    private val next = AtomicInteger()
    private val lanes = List(4) { Lane() }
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
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        fun remaining(): Long {
            val left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
            if (left <= 0) throw SocketTimeoutException("DoT budget exhausted")
            return left
        }
        fun socketTimeout() = remaining().coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        return slots.withSlot(remaining()) { lane ->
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
                    val ips = addresses(remaining())
                    lane.ensure(token)
                    if (ips.isEmpty()) throw IOException("No DoT bootstrap")
                    val raw = ProtectedSocketFactory(protect).createSocket()
                    lane.attach(token, raw)
                    raw.soTimeout = socketTimeout()
                    raw.connect(InetSocketAddress(ips[Math.floorMod(next.getAndIncrement(), ips.size)], port), socketTimeout())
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
                val out = DataOutputStream(tls.outputStream)
                out.writeShort(message.size)
                out.write(message)
                out.flush()
                tls.soTimeout = socketTimeout()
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

// Only the resolver's hostname reaches the bootstrap service. A failed
// bootstrap cannot send the original DNS request to another resolver.
internal fun bootstrapResolver(context: Context, host: String, protect: (Socket) -> Boolean,
    budgetMs: Long = DOH_REQUEST_BUDGET_MS): List<InetAddress> {
    val bootstrap = DohClient(context, requireNotNull(ResolverCatalog.standard("dns.quad9.net")), protect)
    return try {
        val request = DnsMessage.buildQuery(host)
        listAddresses(request, bootstrap.query(request, budgetMs))
    } finally {
        bootstrap.shutdown()
    }
}
