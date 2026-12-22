package cc.skysparkle.sparkledns

import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException

// One connected socket per tuple preserves reply routing and rejects unrelated peers.
internal class Ipv4UdpForwarder(
    private val protect: (DatagramSocket) -> Boolean,
    private val emit: (ByteArray) -> Unit,
    private val reportFailure: (String) -> Unit = {},
) : Closeable {
    private data class Key(val src: Int, val dst: Int, val sport: Int, val dport: Int)
    // Access order: the least recently used mapping comes first, as in a NAT table.
    private val flows = LinkedHashMap<Key, DatagramSocket>(64, 0.75f, true)
    private val readers = java.util.concurrent.ThreadPoolExecutor(64, 64, 30,
        java.util.concurrent.TimeUnit.SECONDS, java.util.concurrent.ArrayBlockingQueue<Runnable>(64))
        .apply { allowCoreThreadTimeOut(true) }
    private val sender = java.util.concurrent.ThreadPoolExecutor(1, 1, 30,
        java.util.concurrent.TimeUnit.SECONDS, java.util.concurrent.ArrayBlockingQueue<Runnable>(256))
        .apply { allowCoreThreadTimeOut(true) }
    @Volatile private var closed = false
    @Volatile private var generation = 0L

    fun forward(packet: UdpPacket) {
        if (closed) return
        val epoch = generation
        try {
            sender.execute { send(packet, epoch) }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            reportFailure("SEND_QUEUE_FULL")
        }
    }

    @Synchronized
    private fun send(packet: UdpPacket, epoch: Long) {
        // DNS must be handled locally; do not forward plaintext DNS or DoT/DoQ.
        if (closed || epoch != generation || packet.dstPort == 53 || DnsEgressPolicy.blockUdp(packet.dstIp, packet.dstPort)) return
        val key = Key(packet.srcIp, packet.dstIp, packet.srcPort, packet.dstPort)
        var socket = flows[key]
        if (socket == null) {
            if (flows.size >= 64) {
                // Replace the oldest mapping instead of dropping every new one.
                val entries = flows.entries.iterator()
                val oldest = entries.next().value
                entries.remove()
                oldest.close()
                reportFailure("FLOW_EVICTED")
            }
            val created = try { DatagramSocket(null) } catch (_: Exception) { return }
            try {
                created.bind(InetSocketAddress(0))
                if (!protect(created)) { reportFailure("PROTECT_FAILED"); created.close(); return }
                val address = InetAddress.getByAddress(ByteArray(4).also { put32(it, 0, packet.dstIp) })
                created.soTimeout = 30_000
                created.connect(InetSocketAddress(address, packet.dstPort))
                flows[key] = created
                readers.execute { receive(key, created, packet) }
                socket = created
            } catch (_: Exception) {
                reportFailure("CONNECT_IO")
                flows.remove(key)
                created.close()
                return
            }
        }
        try {
            socket.send(DatagramPacket(packet.payload, packet.payload.size))
        } catch (_: Exception) {
            reportFailure("SEND_IO")
            socket.close()
            flows.remove(key)
        }
    }

    private fun receive(key: Key, socket: DatagramSocket, template: UdpPacket) {
        try {
            // Receive the entire UDP datagram or drop it; never forward a truncated reply.
            val buffer = ByteArray(65535)
            while (!socket.isClosed) {
                val datagram = DatagramPacket(buffer, buffer.size)
                socket.receive(datagram)
                // Current TUN MTU is 4096; oversized replies require fragmentation support.
                synchronized(this) {
                    if (!closed && flows[key] === socket) {
                        if (datagram.length <= 4068) emit(Packet.buildReply(template, buffer.copyOf(datagram.length)))
                        else reportFailure("OVERSIZE_REPLY")
                    }
                }
            }
        } catch (_: SocketTimeoutException) {
        } catch (_: Exception) {
        } finally {
            socket.close()
            synchronized(this) { if (flows[key] === socket) flows.remove(key) }
        }
    }

    @Synchronized
    fun networkLost(loss: PhysicalPathLoss) {
        if (loss.all) {
            generation++
            sender.queue.clear()
        }
        val affected = flows.filterValues { loss.affects(it.localAddress) }
        for ((key, socket) in affected) {
            flows.remove(key)
            socket.close()
        }
    }

    fun reset() = networkLost(PhysicalPathLoss.ALL)

    @Synchronized
    override fun close() {
        closed = true
        generation++
        sender.shutdownNow()
        flows.values.forEach { it.close() }
        flows.clear()
        readers.shutdownNow()
    }
}
