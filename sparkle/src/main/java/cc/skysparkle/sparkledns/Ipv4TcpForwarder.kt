package cc.skysparkle.sparkledns

import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import kotlin.random.Random

// Local IPv4 TCP proxy; transport edge cases require device validation.
internal class Ipv4TcpForwarder(
    private val protect: (Socket) -> Boolean,
    private val emit: (ByteArray) -> Unit,
    private val maxFlows: Int = 64,
    private val resolveDns: (Ipv4TcpPacket, ByteArray) -> ByteArray?,
) : Closeable {
    private data class Key(val src: Int, val dst: Int, val sport: Int, val dport: Int)
    private val flows = HashMap<Key, Flow>()
    private val workers = java.util.concurrent.ThreadPoolExecutor(maxFlows, maxFlows, 0,
        java.util.concurrent.TimeUnit.MILLISECONDS, java.util.concurrent.ArrayBlockingQueue<Runnable>(maxFlows))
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
        if (DnsEgressPolicy.blockTcp(p.dst, p.dport) || flows.size >= maxFlows ||
            p.flags and Ipv4TcpPacket.SYN == 0 ||
            p.flags and Ipv4TcpPacket.ACK != 0) {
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
            abort(p)
        }
    }

    private inner class Flow(private val initial: Ipv4TcpPacket) : Closeable {
        private val socket = Socket(Proxy.NO_PROXY)
        private val lock = java.lang.Object()
        private val inbound = java.util.concurrent.ArrayBlockingQueue<Ipv4TcpPacket>(32)
        @Volatile private var stopped = false
        @Volatile private var expected = initial.seq + 1
        @Volatile private var next = Random.nextInt()
        private var acknowledged = next
        private var window = initial.window
        private var established = false

        fun accept(p: Ipv4TcpPacket) {
            if (p.flags and Ipv4TcpPacket.RST != 0) { close(); return }
            synchronized(lock) {
                if (p.flags and Ipv4TcpPacket.ACK != 0 &&
                    p.ack - acknowledged in 0..(next - acknowledged)) {
                    acknowledged = p.ack
                    if (p.ack == next) established = true
                    window = p.window
                }
                lock.notifyAll()
            }
            if (p.payload.isNotEmpty() || p.flags and Ipv4TcpPacket.FIN != 0) {
                if (synchronized(lock) { established }) inbound.offer(p)
            }
        }

        private fun sendReliable(flags: Int, data: ByteArray = byteArrayOf()): Boolean {
            synchronized(lock) {
                val sequence = next
                next += data.size + if (flags and (Ipv4TcpPacket.SYN or Ipv4TcpPacket.FIN) != 0) 1 else 0
                repeat(6) {
                    if (stopped) return false
                    if (data.isEmpty()) {
                        emit(initial.reply(sequence, expected, flags))
                    } else {
                        // Bounded flight of TCP segments. Cumulative ACKs advance
                        // the retransmit point, and paired frames avoid waiting for
                        // the client's delayed ACK after every 1200-byte read.
                        var offset = (acknowledged - sequence).coerceIn(0, data.size)
                        while (offset < data.size) {
                            val end = minOf(offset + 1200, data.size)
                            emit(initial.reply(sequence + offset, expected, flags, data.copyOfRange(offset, end)))
                            offset = end
                        }
                    }
                    val deadline = System.nanoTime() + 1_000_000_000L
                    while (!stopped && acknowledged != next && System.nanoTime() < deadline) lock.wait(100)
                    if (acknowledged == next) return true
                }
                if (stopped) return false
                // The caller's failure path sends RST, so the app does not keep
                // a dead HTTPS stream open after the retransmission limit.
                throw java.net.SocketTimeoutException("TCP acknowledgement timeout")
            }
        }

        fun run() {
            if (stopped) return
            try {
                if (initial.dport == 53) { runDns(); return }
                fun connect() {
                    socket.bind(InetSocketAddress(0))
                    if (!protect(socket)) throw java.io.IOException("VPN protection failed")
                    val address = InetAddress.getByAddress(ByteArray(4).also { put32(it, 0, initial.dst) })
                    socket.connect(InetSocketAddress(address, initial.dport), 5000)
                    socket.soTimeout = 100
                }
                val gate = if (initial.dport == 443) TlsHelloGate() else null
                val prefix = java.io.ByteArrayOutputStream()
                if (gate == null) connect()
                if (!sendReliable(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK)) return
                val gateDeadline = System.nanoTime() + 10_000_000_000L
                val buffer = ByteArray(8 * 1200)
                var localFin = false
                var remoteFin = false
                var lastActivity = System.nanoTime()
                while (!stopped && !(localFin && remoteFin)) {
                    val p = inbound.poll()
                    if (p != null) {
                        val overlap = expected - p.seq
                        if (overlap in 0..p.payload.size && !localFin) {
                            val data = p.payload.copyOfRange(overlap, p.payload.size)
                            if (!socket.isConnected) {
                                if (prefix.size() + data.size > 65536) throw java.io.IOException("TLS prefix too large")
                                prefix.write(data)
                                when (gate?.accept(data)) {
                                    TlsHelloGate.Decision.BLOCK -> throw java.io.IOException("Blocked encrypted DNS endpoint")
                                    TlsHelloGate.Decision.ALLOW -> {
                                        connect()
                                        socket.getOutputStream().write(prefix.toByteArray())
                                        prefix.reset()
                                    }
                                    else -> Unit
                                }
                            } else socket.getOutputStream().write(data)
                            expected += data.size
                            if (p.flags and Ipv4TcpPacket.FIN != 0) {
                                expected++
                                if (!socket.isConnected) throw java.io.IOException("Incomplete TLS prefix")
                                socket.shutdownOutput()
                                localFin = true
                            }
                            lastActivity = System.nanoTime()
                        }
                        emit(initial.reply(next, expected, Ipv4TcpPacket.ACK))
                    }
                    val limit = synchronized(lock) { minOf(window, buffer.size) }
                    if (!socket.isConnected && System.nanoTime() > gateDeadline) throw java.io.IOException("TLS prefix timed out")
                    if (socket.isConnected && !remoteFin && limit > 0) {
                        val n = try { socket.getInputStream().read(buffer, 0, limit) } catch (_: java.net.SocketTimeoutException) { 0 }
                        if (n < 0) {
                            if (!sendReliable(Ipv4TcpPacket.FIN or Ipv4TcpPacket.ACK)) return
                            remoteFin = true
                        } else if (n > 0) {
                            if (!sendReliable(Ipv4TcpPacket.PSH or Ipv4TcpPacket.ACK, buffer.copyOf(n))) return
                            lastActivity = System.nanoTime()
                        }
                    } else if (p == null) Thread.sleep(20)
                    if (System.nanoTime() - lastActivity > 300_000_000_000L) throw java.io.IOException("TCP flow idle")
                }
            } catch (_: Exception) {
                if (!stopped) runCatching { emit(initial.reply(next, expected, Ipv4TcpPacket.RST or Ipv4TcpPacket.ACK)) }
            }
        }

        private fun runDns() {
            if (!sendReliable(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK)) return
            var pending = ByteArray(0)
            var deadline = System.nanoTime() + 30_000_000_000L
            while (!stopped) {
                val p = inbound.poll(250, java.util.concurrent.TimeUnit.MILLISECONDS) ?: run {
                    if (System.nanoTime() > deadline) throw java.io.IOException("DNS TCP flow idle")
                    null
                } ?: continue
                deadline = System.nanoTime() + 30_000_000_000L
                val overlap = expected - p.seq
                if (overlap !in 0..p.payload.size) {
                    emit(initial.reply(next, expected, Ipv4TcpPacket.ACK))
                    continue
                }
                if (pending.size + p.payload.size - overlap > 65537) return
                pending += p.payload.copyOfRange(overlap, p.payload.size)
                expected += p.payload.size - overlap
                if (p.flags and Ipv4TcpPacket.FIN != 0) expected++
                emit(initial.reply(next, expected, Ipv4TcpPacket.ACK))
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

        override fun close() {
            stopped = true
            runCatching { socket.close() }
            synchronized(lock) { lock.notifyAll() }
        }
    }

    @Synchronized fun reset() {
        flows.values.forEach { it.close() }
        flows.clear()
    }

    @Synchronized override fun close() {
        closed = true
        flows.values.forEach { it.close() }
        flows.clear()
        workers.shutdownNow()
    }
}
