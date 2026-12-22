package cc.skysparkle.sparkledns

import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test

class FlowEvictionTest {
    private val source = 0x0a6fde01
    private val target = 0x08080808

    // TCP/53 flows stay local, so no upstream socket is needed here.
    private fun exchange(evictAfterMs: Long): List<Ipv4TcpPacket> {
        val emitted = LinkedBlockingQueue<Ipv4TcpPacket>()
        val forwarder = Ipv4TcpForwarder({ error("no upstream socket expected") },
            { bytes -> emitted.add(requireNotNull(Ipv4TcpPacket.parse(bytes, bytes.size))) },
            maxFlows = 1, evictAfterMs = evictAfterMs, resolveDns = { _, _ -> null })
        fun syn(port: Int) = Ipv4TcpPacket(source, target, port, 53, 100, 0, Ipv4TcpPacket.SYN, 16384, byteArrayOf())
        fun next() = requireNotNull(emitted.poll(5, TimeUnit.SECONDS))
        forwarder.use {
            it.forward(syn(40000))
            next()
            it.forward(syn(40001))
            return if (evictAfterMs == 0L) listOf(next(), next()) else listOf(next())
        }
    }

    @Test fun fullTableReplacesTheLongestIdleConnection() {
        val replies = exchange(0)
        val reset = replies.single { it.dport == 40000 }
        assertTrue(reset.flags and Ipv4TcpPacket.RST != 0)
        val accepted = replies.single { it.dport == 40001 }
        assertEquals(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK, accepted.flags)
    }

    @Test fun recentConnectionsAreNotReplaced() {
        val reply = exchange(60_000).single()
        assertEquals(40001, reply.dport)
        assertTrue(reply.flags and Ipv4TcpPacket.RST != 0)
    }
}
