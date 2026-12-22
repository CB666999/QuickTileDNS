package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class PhysicalPathRecoveryTest {
    private val wifi = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val cell = InetAddress.getByAddress(byteArrayOf(10, 0, 2, 15))

    @Test fun onlyProvenLostSourceAddressesAreRetired() {
        val lost = PhysicalPathLoss.from(setOf(cell), setOf(wifi), true)
        assertTrue(lost.hasAffectedPaths)
        assertTrue(lost.affects(cell))
        assertFalse(lost.affects(wifi))
        assertFalse(lost.affects(null))
        assertFalse(lost.affects(InetAddress.getByAddress(ByteArray(4))))
        assertFalse(PhysicalPathLoss.from(setOf(wifi), setOf(wifi), true).hasAffectedPaths)
        assertFalse(PhysicalPathLoss.from(emptySet(), setOf(wifi), true).hasAffectedPaths)
        assertTrue(PhysicalPathLoss.from(setOf(cell), emptySet(), false).affects(null))
    }

    @Test fun unrelatedLossPreservesLiveTcpFlowAndActualLossNotifiesClient() {
        val emitted = LinkedBlockingQueue<Ipv4TcpPacket>()
        val errors = LinkedBlockingQueue<String>()
        val accepted = CountDownLatch(1)
        val ready = CountDownLatch(1)
        ServerSocket(0, 1, wifi).use { server ->
            server.soTimeout = 5000
            val remote = Thread {
                try {
                    server.accept().use { socket ->
                        socket.soTimeout = 5000
                        accepted.countDown()
                        val value = socket.getInputStream().read()
                        if (value >= 0) {
                            socket.getOutputStream().write(value)
                            socket.getOutputStream().flush()
                            ready.countDown()
                            socket.getInputStream().read()
                        }
                    }
                } catch (_: Exception) { }
            }.apply { isDaemon = true; start() }
            Ipv4TcpForwarder({ true },
                { emitted.add(requireNotNull(Ipv4TcpPacket.parse(it, it.size))) },
                reportFailure = { errors.add(it) },
                resolveDns = { _, _ -> error("Ordinary TCP must not resolve DNS") }).use { fwd ->
                fun client(seq: Int, ack: Int, flags: Int, data: ByteArray = byteArrayOf()) =
                    Ipv4TcpPacket(0x0a6fde01, 0x7f000001, 43000, server.localPort,
                        seq, ack, flags, 16384, data)
                fwd.forward(client(100, 0, Ipv4TcpPacket.SYN))
                val syn = requireNotNull(emitted.poll(5, TimeUnit.SECONDS))
                assertEquals(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK, syn.flags)
                assertTrue(accepted.await(5, TimeUnit.SECONDS))
                fwd.forward(client(101, syn.seq + 1, Ipv4TcpPacket.ACK))
                fwd.networkLost(PhysicalPathLoss.from(setOf(cell), setOf(wifi), true))
                assertTrue("Secondary loss must not emit a reset", errors.isEmpty())
                fwd.forward(client(101, syn.seq + 1, Ipv4TcpPacket.ACK, byteArrayOf(77)))
                assertTrue(ready.await(5, TimeUnit.SECONDS))
                var echoed: Ipv4TcpPacket
                do { echoed = requireNotNull(emitted.poll(5, TimeUnit.SECONDS)) }
                while (echoed.payload.isEmpty() && echoed.flags and Ipv4TcpPacket.RST == 0)
                assertArrayEquals(byteArrayOf(77), echoed.payload)
                fwd.forward(client(102, echoed.seq + echoed.payload.size, Ipv4TcpPacket.ACK))
                fwd.networkLost(PhysicalPathLoss.from(setOf(wifi), setOf(cell), true))
                var reset: Ipv4TcpPacket
                do { reset = requireNotNull(emitted.poll(5, TimeUnit.SECONDS)) }
                while (reset.flags and Ipv4TcpPacket.RST == 0)
                assertEquals(echoed.seq + echoed.payload.size, reset.seq)
                assertEquals(102, reset.ack)
                assertEquals("NETWORK_LOST", errors.poll(2, TimeUnit.SECONDS))
            }
            remote.join(1000)
        }
    }

    @Test fun selectiveLossInvalidatesOnlyTheMatchingDotLaneLease() {
        ServerSocket(0, 1, wifi).use { server ->
            Socket().use { raw ->
                raw.connect(InetSocketAddress(wifi, server.localPort), 1000)
                server.accept().use {
                    val lane = DotLane({ false }, clock = { 1L })
                    val token = Any()
                    lane.begin(token)
                    lane.attach(token, raw)
                    assertNull(lane.detachIfAffected(PhysicalPathLoss.from(setOf(cell), setOf(wifi), true)))
                    lane.ensure(token)
                    assertSame(raw, lane.detachIfAffected(PhysicalPathLoss.from(setOf(wifi), setOf(cell), true)))
                    assertThrows(DotLaneInvalidatedException::class.java) { lane.ensure(token) }
                    lane.finish(token, false)
                }
            }
        }
    }
}
