package cc.skysparkle.sparkledns

import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import kotlin.random.Random

// Push connections send heartbeats up to about every 28 minutes.
internal const val TCP_IDLE_TIMEOUT_MS = 30L * 60_000
// Only a connection silent for this long may make room for a new one.
internal const val TCP_EVICT_AFTER_MS = 60_000L
// One outbound connect may bridge a short mobile outage instead of resetting
// the app after 5 s. Unreachable networks are retried within this budget.
internal const val TCP_CONNECT_BUDGET_MS = 15_000
internal const val TCP_CONNECT_RETRY_PAUSE_MS = 500L
// Download segments without any ACK progress are resent with backoff
// (about 31 s in total) instead of six fixed 1 s waits.
internal val TCP_DOWNLOAD_ACK_WAITS_MS = longArrayOf(1_000, 1_000, 2_000, 4_000, 8_000, 15_000)
// An app that stops reading (background, paused video with full buffer)
// announces a zero window. Like a normal TCP peer, wait for it as long as
// an idle flow may live, and probe so a lost window update cannot stall it.
internal const val TCP_ZERO_WINDOW_MAX_MS = TCP_IDLE_TIMEOUT_MS
internal const val TCP_ZERO_WINDOW_PROBE_MS = 5_000L

internal class TcpZeroWindowTimeout : java.net.SocketTimeoutException("TCP zero window")

/**
 * Connects within one bounded budget. A refused connection is the server's
 * answer and is never repeated; a timeout already used the remaining budget.
 * Other I/O errors (no route, network unreachable) are retried after a pause.
 */
internal fun connectWithin(
    budgetMs: Int,
    pauseMs: Long,
    stopped: () -> Boolean,
    attempt: (timeoutMs: Int) -> Socket,
): Socket {
    val deadline = System.nanoTime() + budgetMs * 1_000_000L
    while (true) {
        val left = (deadline - System.nanoTime()) / 1_000_000L
        if (left <= 0) throw java.net.SocketTimeoutException("TCP connect budget exhausted")
        try {
            return attempt(left.toInt())
        } catch (e: java.net.SocketTimeoutException) {
            throw e
        } catch (e: java.io.IOException) {
            if (stopped() || e.message?.contains("refused", ignoreCase = true) == true ||
                (deadline - System.nanoTime()) / 1_000_000L <= pauseMs) throw e
            Thread.sleep(pauseMs)
        }
    }
}

// Bounded local IPv4 TCP proxy, with independent upload and download workers.
internal class Ipv4TcpForwarder(
    private val protect: (Socket) -> Boolean,
    private val emit: (ByteArray) -> Unit,
    private val maxFlows: Int = 64,
    private val reportFailure: (String) -> Unit = {},
    private val evictAfterMs: Long = TCP_EVICT_AFTER_MS,
    private val ackWaitsMs: LongArray = TCP_DOWNLOAD_ACK_WAITS_MS,
    private val zeroWindowMaxMs: Long = TCP_ZERO_WINDOW_MAX_MS,
    private val zeroWindowProbeMs: Long = TCP_ZERO_WINDOW_PROBE_MS,
    private val resolveDns: (Ipv4TcpPacket, ByteArray) -> ByteArray?,
) : Closeable {
    private data class Key(val src: Int, val dst: Int, val sport: Int, val dport: Int)
    private val flows = HashMap<Key, Flow>()
    private val workers = java.util.concurrent.ThreadPoolExecutor(maxFlows, maxFlows, 0,
        java.util.concurrent.TimeUnit.MILLISECONDS, java.util.concurrent.ArrayBlockingQueue<Runnable>(maxFlows))
    private val readers = java.util.concurrent.ThreadPoolExecutor(maxFlows, maxFlows, 30,
        java.util.concurrent.TimeUnit.SECONDS, java.util.concurrent.ArrayBlockingQueue<Runnable>(maxFlows))
        .apply { allowCoreThreadTimeOut(true) }
    private val writeWatchdog = java.util.concurrent.ScheduledThreadPoolExecutor(1) { task ->
        Thread(task, "ipv4-upload-watchdog").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }
    init { workers.setKeepAliveTime(30, java.util.concurrent.TimeUnit.SECONDS); workers.allowCoreThreadTimeOut(true) }
    private var closed = false

    @Synchronized fun abort(p: Ipv4TcpPacket) {
        flows.remove(Key(p.src, p.dst, p.sport, p.dport))?.close()
        if (p.flags and Ipv4TcpPacket.RST != 0) return
        if (p.flags and Ipv4TcpPacket.ACK != 0) {
            emit(p.reply(p.ack, 0, Ipv4TcpPacket.RST))
        } else {
            val end = p.seq + p.payload.size +
                (if (p.flags and Ipv4TcpPacket.SYN != 0) 1 else 0) +
                (if (p.flags and Ipv4TcpPacket.FIN != 0) 1 else 0)
            emit(p.reply(0, end, Ipv4TcpPacket.RST or Ipv4TcpPacket.ACK))
        }
    }

    @Synchronized fun forward(p: Ipv4TcpPacket) {
        if (closed) return
        val key = Key(p.src, p.dst, p.sport, p.dport)
        flows[key]?.let { it.accept(p); return }
        if (p.flags and Ipv4TcpPacket.RST != 0) return
        if (flows.size >= maxFlows && p.flags and Ipv4TcpPacket.SYN != 0 &&
            p.flags and Ipv4TcpPacket.ACK == 0 && !DnsEgressPolicy.blockTcp(p.dst, p.dport)) evictIdle()
        if (DnsEgressPolicy.blockTcp(p.dst, p.dport) || flows.size >= maxFlows ||
            p.flags and Ipv4TcpPacket.SYN == 0 ||
            p.flags and Ipv4TcpPacket.ACK != 0) {
            if (flows.size >= maxFlows) reportFailure("FLOW_LIMIT")
            abort(p)
            return
        }
        val flow = Flow(p)
        flows[key] = flow
        try {
            workers.execute {
                try { flow.run() } finally {
                    flow.close()
                    synchronized(this) { if (flows[key] === flow) flows.remove(key) }
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            reportFailure("WORKER_LIMIT")
            abort(p)
        }
    }

    // Caller holds the forwarder lock. The longest silent flow gets a TCP reset.
    private fun evictIdle() {
        val now = System.nanoTime()
        val oldest = flows.entries.maxByOrNull { now - it.value.lastActivity } ?: return
        if (now - oldest.value.lastActivity < evictAfterMs * 1_000_000) return
        val flow = oldest.value
        flows.remove(oldest.key)
        flow.evict()
    }

    private inner class Flow(private val initial: Ipv4TcpPacket) : Closeable {
        // Replaced only by connect retries, before any reader or upload uses it.
        @Volatile private var socket = Socket(Proxy.NO_PROXY)
        private val lock = java.lang.Object()
        private val inbound = TcpUploadQueue(initial.seq + 1)
        @Volatile private var stopped = false
        private val expected get() = inbound.expected
        @Volatile private var next = Random.nextInt()
        private var acknowledged = next
        private var sent = next
        private var window = initial.window
        private var established = false
        @Volatile private var localFin = false
        @Volatile private var remoteFin = false
        @Volatile var lastActivity = System.nanoTime()
            private set
        private var readerStarted = false

        fun accept(p: Ipv4TcpPacket) {
            if (p.flags and Ipv4TcpPacket.RST != 0) { close(); return }
            synchronized(lock) {
                if (p.flags and Ipv4TcpPacket.ACK != 0 &&
                    p.ack - acknowledged in 0..(sent - acknowledged)) {
                    acknowledged = p.ack
                    if (p.ack == next) established = true
                    window = p.window
                }
                lock.notifyAll()
                if (established && (p.payload.isNotEmpty() || p.flags and Ipv4TcpPacket.FIN != 0)) {
                    if (inbound.offer(p) == TcpUploadQueue.Result.FULL)
                        reportFailure("UPLOAD_BACKPRESSURE")
                    // ACK retained contiguous bytes. Duplicate and gap ACKs
                    // carry the actual remaining receive window, not a constant.
                    if (!stopped) emit(initial.reply(sent, expected, Ipv4TcpPacket.ACK,
                        advertisedWindow = inbound.window()))
                }
            }
        }

        // SO_TIMEOUT only bounds reads. Close this flow, not the VPN, if a
        // remote peer leaves the protected TCP write blocked indefinitely.
        private fun upload(data: ByteArray) {
            if (data.isEmpty()) return
            val finished = java.util.concurrent.atomic.AtomicBoolean(false)
            val timer = writeWatchdog.schedule({
                if (finished.compareAndSet(false, true)) fail("UPLOAD_STALL")
            }, 15, java.util.concurrent.TimeUnit.SECONDS)
            try { socket.getOutputStream().write(data) }
            finally { finished.set(true); timer.cancel(false) }
        }

        private fun consumed(p: Ipv4TcpPacket) {
            synchronized(lock) {
                val before = inbound.window()
                inbound.consumed(p)
                // Update a small/zero advertised window without generating a
                // redundant second ACK for every small upload.
                if (!stopped && before < 4096 && inbound.window() > before) emit(initial.reply(sent, expected, Ipv4TcpPacket.ACK,
                    advertisedWindow = inbound.window()))
            }
        }

        // Caller holds lock. Returns false only when the flow stopped. Uploads
        // from the app keep the wait alive, like an active connection.
        private fun awaitWindow(): Boolean {
            val started = System.nanoTime()
            while (!stopped && window == 0) {
                val since = maxOf(started, lastActivity)
                val left = zeroWindowMaxMs - (System.nanoTime() - since) / 1_000_000L
                if (left <= 0) throw TcpZeroWindowTimeout()
                val probeAt = System.nanoTime() + minOf(zeroWindowProbeMs, left) * 1_000_000L
                while (!stopped && window == 0 && System.nanoTime() < probeAt) lock.wait(100)
                // Zero-window probe: an already acknowledged sequence number
                // makes the device's TCP stack answer with its current window.
                if (!stopped && window == 0) emit(initial.reply(acknowledged - 1, expected, Ipv4TcpPacket.ACK,
                    advertisedWindow = inbound.window()))
            }
            return !stopped
        }

        private fun sendReliable(flags: Int, data: ByteArray = byteArrayOf()): Boolean {
            synchronized(lock) {
                val sequence = next
                next += data.size + if (flags and (Ipv4TcpPacket.SYN or Ipv4TcpPacket.FIN) != 0) 1 else 0
                var misses = 0
                while (true) {
                    if (stopped) return false
                    if (data.isNotEmpty() && window == 0 && !awaitWindow()) return false
                    if (data.isEmpty()) {
                        emit(initial.reply(sequence, expected, flags, advertisedWindow = inbound.window()))
                        sent = next
                    } else {
                        // Bounded flight of TCP segments. Cumulative ACKs advance
                        // the retransmit point, and paired frames avoid waiting for
                        // the client's delayed ACK after every 1200-byte read.
                        var offset = (acknowledged - sequence).coerceIn(0, data.size)
                        // Honor updated unscaled receive windows including
                        // zero-window announcements during retransmission.
                        val allowed = minOf(data.size, offset + window)
                        while (offset < allowed) {
                            val end = minOf(offset + 1200, allowed)
                            emit(initial.reply(sequence + offset, expected, flags, data.copyOfRange(offset, end), inbound.window()))
                            if (sequence + end - sent > 0) sent = sequence + end
                            offset = end
                        }
                    }
                    val before = acknowledged
                    val deadline = System.nanoTime() + ackWaitsMs[misses.coerceAtMost(ackWaitsMs.size - 1)] * 1_000_000L
                    while (!stopped && acknowledged != next && System.nanoTime() < deadline &&
                        !(data.isNotEmpty() && window == 0)) lock.wait(100)
                    if (acknowledged == next) return true
                    if (stopped) return false
                    // ACK progress or a zero window is the app's TCP stack
                    // answering; only silence counts as a missed round.
                    if (acknowledged != before || (data.isNotEmpty() && window == 0)) misses = 0
                    else if (++misses >= ackWaitsMs.size) {
                        // The caller's failure path sends RST, so the app does not keep
                        // a dead HTTPS stream open after the retransmission limit.
                        throw java.net.SocketTimeoutException("TCP acknowledgement timeout")
                    }
                }
            }
        }

        private fun fail(code: String) {
            synchronized(lock) {
                if (stopped) return
                reportFailure(code)
                runCatching { emit(initial.reply(acknowledged, expected, Ipv4TcpPacket.RST or Ipv4TcpPacket.ACK)) }
                stopped = true
                lock.notifyAll()
            }
            runCatching { socket.close() }
        }

        private fun startReader() {
            if (readerStarted) return
            readerStarted = true
            readers.execute {
                try {
                    val buffer = ByteArray(8 * 1200)
                    val input = socket.getInputStream()
                    while (!stopped && !remoteFin) {
                        val limit = synchronized(lock) {
                            if (window == 0 && !awaitWindow()) return@execute
                            minOf(window, buffer.size)
                        }
                        if (stopped) return@execute
                        val n = try { input.read(buffer, 0, limit) }
                            catch (_: java.net.SocketTimeoutException) { 0 }
                        if (n < 0) {
                            if (sendReliable(Ipv4TcpPacket.FIN or Ipv4TcpPacket.ACK)) remoteFin = true
                        } else if (n > 0) {
                            lastActivity = System.nanoTime()
                            if (!sendReliable(Ipv4TcpPacket.PSH or Ipv4TcpPacket.ACK, buffer.copyOf(n))) return@execute
                        }
                    }
                } catch (_: TcpZeroWindowTimeout) {
                    fail("DOWNLOAD_ZERO_WINDOW")
                } catch (_: java.net.SocketTimeoutException) {
                    fail("DOWNLOAD_ACK_TIMEOUT")
                } catch (_: Exception) {
                    fail("DOWNLOAD_IO")
                }
            }
        }

        fun run() {
            if (stopped) return
            var phase = "CONNECT"
            try {
                if (initial.dport == 53) { phase = "DNS_TCP"; runDns(); return }
                fun connect() {
                    phase = "CONNECT"
                    val address = InetAddress.getByAddress(ByteArray(4).also { put32(it, 0, initial.dst) })
                    var tries = 0
                    connectWithin(TCP_CONNECT_BUDGET_MS, TCP_CONNECT_RETRY_PAUSE_MS, { stopped }) { timeoutMs ->
                        // A failed connect leaves the socket unusable; use a fresh one.
                        if (tries++ > 0) {
                            runCatching { socket.close() }
                            socket = Socket(Proxy.NO_PROXY)
                            if (stopped) { runCatching { socket.close() }; throw java.io.IOException("Flow stopped") }
                        }
                        socket.bind(InetSocketAddress(0))
                        if (!protect(socket)) throw java.io.IOException("VPN protection failed")
                        socket.connect(InetSocketAddress(address, initial.dport), timeoutMs)
                        socket
                    }
                    socket.soTimeout = 1000
                    socket.tcpNoDelay = true
                    phase = "UPLOAD"
                }
                val gate = if (initial.dport == 443) TlsHelloGate() else null
                val prefix = java.io.ByteArrayOutputStream()
                if (gate == null) connect()
                phase = "SYN_ACK"
                if (!sendReliable(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK)) return
                phase = "UPLOAD"
                val gateDeadline = System.nanoTime() + 10_000_000_000L
                if (socket.isConnected) startReader()
                // The upload loop never waits for a remote read or for the
                // client's download ACK. This prevents bidirectional stalls
                // in long HTTPS connections, TLS handshakes and streaming.
                while (!stopped && !(localFin && remoteFin)) {
                    val p = inbound.poll(250)
                    if (p != null) {
                        if (!localFin) {
                            val data = p.payload
                            if (!socket.isConnected) {
                                if (prefix.size() + data.size > 65536) throw java.io.IOException("TLS prefix too large")
                                prefix.write(data)
                                when (gate?.accept(data)) {
                                    TlsHelloGate.Decision.BLOCK -> { fail("TLS_ENDPOINT_BLOCKED"); return }
                                    TlsHelloGate.Decision.ALLOW -> {
                                        connect()
                                        upload(prefix.toByteArray())
                                        prefix.reset()
                                    }
                                    else -> Unit
                                }
                            } else upload(data)
                            if (p.flags and Ipv4TcpPacket.FIN != 0) {
                                if (!socket.isConnected) throw java.io.IOException("Incomplete TLS prefix")
                                socket.shutdownOutput()
                                localFin = true
                            }
                            lastActivity = System.nanoTime()
                        }
                        consumed(p)
                        if (socket.isConnected) startReader()
                    }
                    if (!socket.isConnected && System.nanoTime() > gateDeadline) {
                        fail("TLS_PREFIX_TIMEOUT"); return
                    }
                    if (System.nanoTime() - lastActivity > TCP_IDLE_TIMEOUT_MS * 1_000_000) {
                        fail("FLOW_IDLE"); return
                    }
                }
            } catch (_: java.net.SocketTimeoutException) {
                fail(phase + "_TIMEOUT")
            } catch (_: Exception) {
                fail(phase + "_IO")
            }
        }

        private fun runDns() {
            if (!sendReliable(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK)) return
            var pending = ByteArray(0)
            var deadline = System.nanoTime() + 30_000_000_000L
            while (!stopped) {
                val p = inbound.poll(250) ?: run {
                    if (System.nanoTime() > deadline) throw java.io.IOException("DNS TCP flow idle")
                    null
                } ?: continue
                deadline = System.nanoTime() + 30_000_000_000L
                if (pending.size + p.payload.size > 65537) return
                pending += p.payload
                consumed(p)
                while (pending.size >= 2) {
                    val size = u16(pending, 0)
                    if (size < 12) return
                    if (pending.size < size + 2) break
                    val query = pending.copyOfRange(2, size + 2)
                    pending = pending.copyOfRange(size + 2, pending.size)
                    val answer = resolveDns(initial, query) ?: DnsMessage.servfail(query) ?: return
                    if (answer.size > 65535) return
                    val framed = ByteArray(answer.size + 2)
                    put16(framed, 0, answer.size)
                    answer.copyInto(framed, 2)
                    var offset = 0
                    while (offset < framed.size) {
                        val limit = synchronized(lock) {
                            val deadline = System.nanoTime() + 10_000_000_000L
                            while (!stopped && window == 0 && System.nanoTime() < deadline) lock.wait(100)
                            minOf(window, 1200, framed.size - offset)
                        }
                        if (limit <= 0 || stopped) return
                        if (!sendReliable(Ipv4TcpPacket.PSH or Ipv4TcpPacket.ACK, framed.copyOfRange(offset, offset + limit))) return
                        offset += limit
                    }
                }
                if (p.flags and Ipv4TcpPacket.FIN != 0) {
                    sendReliable(Ipv4TcpPacket.FIN or Ipv4TcpPacket.ACK)
                    return
                }
            }
        }

        fun evict() = fail("FLOW_EVICTED")

        fun affectedBy(loss: PhysicalPathLoss): Boolean =
            initial.dport != 53 && loss.affects(socket.localAddress)

        fun pathLost() {
            // Previously reset() closed the proxy silently. Send a TCP RST
            // on the TUN so a waiting TLS handshake can reconnect immediately.
            fail("NETWORK_LOST")
        }

        override fun close() {
            stopped = true
            runCatching { socket.close() }
            synchronized(lock) { lock.notifyAll() }
        }
    }

    @Synchronized fun networkLost(loss: PhysicalPathLoss) {
        val affected = flows.filterValues { it.affectedBy(loss) }
        for ((key, flow) in affected) {
            flows.remove(key)
            flow.pathLost()
        }
    }

    @Synchronized fun reset() {
        flows.values.forEach { it.pathLost() }
        flows.clear()
    }

    @Synchronized override fun close() {
        closed = true
        flows.values.forEach { it.close() }
        flows.clear()
        workers.shutdownNow()
        readers.shutdownNow()
        writeWatchdog.shutdownNow()
    }
}
