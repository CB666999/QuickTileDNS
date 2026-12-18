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
) : Closeable {
    private data class Key(val src: Int, val dst: Int, val sport: Int, val dport: Int)
    private val flows = HashMap<Key, DatagramSocket>()
    private val readers = java.util.concurrent.ThreadPoolExecutor(64, 64, 0,
        java.util.concurrent.TimeUnit.MILLISECONDS, java.util.concurrent.ArrayBlockingQueue<Runnable>(64))
    private var closed = false

    @Synchronized
    fun forward(packet: UdpPacket) {
        // DNS must be handled locally; do not forward plaintext DNS or DoT/DoQ.
        if (closed || packet.dstPort == 53 || DnsEgressPolicy.blockUdp(packet.dstIp, packet.dstPort)) return
        val key = Key(packet.srcIp, packet.dstIp, packet.srcPort, packet.dstPort)
        var socket = flows[key]
        if (socket == null) {
            if (flows.size >= 64) return
            val created = try { DatagramSocket(null) } catch (_: Exception) { return }
            try {
                created.bind(InetSocketAddress(0))
                if (!protect(created)) { created.close(); return }
                val address = InetAddress.getByAddress(ByteArray(4).also { put32(it, 0, packet.dstIp) })
                created.soTimeout = 30_000
                created.connect(InetSocketAddress(address, packet.dstPort))
                flows[key] = created
                readers.execute { receive(key, created, packet) }
                socket = created
            } catch (_: Exception) {
                flows.remove(key)
                created.close()
                return
            }
        }
        try {
            socket.send(DatagramPacket(packet.payload, packet.payload.size))
        } catch (_: Exception) {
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
                if (datagram.length <= 4068) emit(Packet.buildReply(template, buffer.copyOf(datagram.length)))
            }
        } catch (_: SocketTimeoutException) {
        } catch (_: Exception) {
        } finally {
            socket.close()
            synchronized(this) { if (flows[key] === socket) flows.remove(key) }
        }
    }

    @Synchronized
    fun reset() {
        flows.values.forEach { it.close() }
        flows.clear()
    }

    @Synchronized
    override fun close() {
        closed = true
        flows.values.forEach { it.close() }
        flows.clear()
        readers.shutdownNow()
    }
}
