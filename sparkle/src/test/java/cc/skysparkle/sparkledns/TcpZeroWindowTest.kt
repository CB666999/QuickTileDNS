package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * An app that stops reading announces a zero window. The tunnel must wait and
 * probe like a normal TCP peer instead of resetting the connection after 30 s,
 * and only real silence (no ACK at all) may end a flow.
 */
class TcpZeroWindowTest {
    private val source = 0x0a6fde01
    private val loopback = java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    private class Session(
        val server: java.net.ServerSocket,
        val emitted: LinkedBlockingQueue<Ipv4TcpPacket>,
        val failures: LinkedBlockingQueue<String>,
        val release: CountDownLatch,
        val fwd: Ipv4TcpForwarder,
        val port: Int,
    ) : AutoCloseable {
        fun client(seq: Int, ack: Int, flags: Int, window: Int = 16384) =
            Ipv4TcpPacket(0x0a6fde01, 0x7f000001, port, server.localPort, seq, ack, flags, window, byteArrayOf())
        fun next(): Ipv4TcpPacket = requireNotNull(emitted.poll(5, TimeUnit.SECONDS)) { "no packet from tunnel" }
        fun nextData(): Ipv4TcpPacket { while (true) { val p = next(); if (p.payload.isNotEmpty()) return p } }
        override fun close() { release.countDown(); fwd.close(); server.close() }
    }

    /** Server sends byte 1 at once and byte 2 after [Session.release]. */
    private fun session(port: Int, ackWaits: LongArray = TCP_DOWNLOAD_ACK_WAITS_MS,
                        zeroMax: Long = TCP_ZERO_WINDOW_MAX_MS, probe: Long = 200): Session {
        val server = java.net.ServerSocket(0, 1, loopback).apply { soTimeout = 5000 }
        val release = CountDownLatch(1)
        Thread {
            runCatching {
                server.accept().use { s ->
                    s.getOutputStream().apply { write(1); flush() }
                    release.await(20, TimeUnit.SECONDS)
                    s.getOutputStream().apply { write(2); flush() }
                    Thread.sleep(5000)
                }
            }
        }.apply { isDaemon = true; start() }
        val emitted = LinkedBlockingQueue<Ipv4TcpPacket>()
        val failures = LinkedBlockingQueue<String>()
        val fwd = Ipv4TcpForwarder({ true },
            { wire -> emitted.add(requireNotNull(Ipv4TcpPacket.parse(wire, wire.size))) },
            reportFailure = { failures.add(it) },
            ackWaitsMs = ackWaits, zeroWindowMaxMs = zeroMax, zeroWindowProbeMs = probe,
            resolveDns = { _, _ -> error("not DNS") })
        return Session(server, emitted, failures, release, fwd, port)
    }

    private fun Session.handshake(): Ipv4TcpPacket {
        fwd.forward(client(100, 0, Ipv4TcpPacket.SYN))
        val syn = next()
        assertEquals(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK, syn.flags)
        fwd.forward(client(101, syn.seq + 1, Ipv4TcpPacket.ACK))
        val first = nextData()
        assertArrayEquals(byteArrayOf(1), first.payload)
        return first
    }

    @Test fun pausedAppKeepsConnectionAndGetsDataWhenItReadsAgain() {
        session(41001).use { s ->
            val first = s.handshake()
            // App stops reading: ACK the byte but announce a zero window.
            s.fwd.forward(s.client(101, first.seq + 1, Ipv4TcpPacket.ACK, window = 0))
            s.release.countDown()
            // Wait well past the probe interval: the tunnel must probe, not reset.
            val probe = s.next()
            assertTrue("zero-window probe must be a pure ACK", probe.payload.isEmpty())
            assertEquals(Ipv4TcpPacket.ACK, probe.flags)
            assertEquals(first.seq, probe.seq)
            Thread.sleep(1500)
            assertNull("no reset while the app pauses", s.failures.poll())
            // App reads again and opens the window.
            s.fwd.forward(s.client(101, first.seq + 1, Ipv4TcpPacket.ACK))
            val second = s.nextData()
            assertArrayEquals(byteArrayOf(2), second.payload)
            assertEquals(first.seq + 1, second.seq)
            s.fwd.forward(s.client(101, second.seq + 1, Ipv4TcpPacket.ACK))
            assertNull(s.failures.poll(300, TimeUnit.MILLISECONDS))
        }
    }

    @Test fun zeroWindowEndsOnlyAfterTheIdleLimitAndIsRoutine() {
        session(41002, zeroMax = 800).use { s ->
            val first = s.handshake()
            s.fwd.forward(s.client(101, first.seq + 1, Ipv4TcpPacket.ACK, window = 0))
            s.release.countDown()
            assertEquals("DOWNLOAD_ZERO_WINDOW", s.failures.poll(5, TimeUnit.SECONDS))
            assertEquals(DiagnosisEventClass.ROUTINE, diagnosisEventClass("ipv4-tcp", "DoT:DOWNLOAD_ZERO_WINDOW"))
        }
    }

    @Test fun silentAppStillTimesOutWithBackoff() {
        session(41003, ackWaits = longArrayOf(100, 200, 300)).use { s ->
            val started = System.nanoTime()
            s.handshake() // never acknowledge the downloaded byte
            assertEquals("DOWNLOAD_ACK_TIMEOUT", s.failures.poll(5, TimeUnit.SECONDS))
            val tookMs = (System.nanoTime() - started) / 1_000_000
            assertTrue("backoff waits must add up, took $tookMs ms", tookMs >= 550)
            // The app's stream is reset, not left open.
            var reset = false
            while (true) { val p = s.emitted.poll(1, TimeUnit.SECONDS) ?: break
                if (p.flags and Ipv4TcpPacket.RST != 0) reset = true }
            assertTrue(reset)
        }
    }

    @Test fun lateAckAfterRetransmitKeepsTheConnection() {
        session(41004, ackWaits = longArrayOf(300, 300)).use { s ->
            val first = s.handshake()
            // The ACK arrives after one retransmission: still accepted.
            Thread.sleep(400)
            s.fwd.forward(s.client(101, first.seq + 1, Ipv4TcpPacket.ACK))
            s.release.countDown()
            var second = s.nextData()
            // Skip the retransmitted first byte that was already queued.
            while (second.seq == first.seq) second = s.nextData()
            assertArrayEquals(byteArrayOf(2), second.payload)
            s.fwd.forward(s.client(101, second.seq + 1, Ipv4TcpPacket.ACK))
            assertNull(s.failures.poll(800, TimeUnit.MILLISECONDS))
        }
    }

    @Test fun defaultsMatchANormalTcpPeer() {
        assertEquals(TCP_IDLE_TIMEOUT_MS, TCP_ZERO_WINDOW_MAX_MS)
        assertTrue(TCP_DOWNLOAD_ACK_WAITS_MS.sum() in 25_000L..60_000L)
    }
}
