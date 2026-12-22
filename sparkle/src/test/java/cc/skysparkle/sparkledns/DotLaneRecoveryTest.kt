package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.io.EOFException
import java.io.IOException
import java.net.SocketException
import java.net.SocketTimeoutException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class DotLaneRecoveryTest {
    private fun tls() = SSLSocketFactory.getDefault().createSocket() as SSLSocket

    @Test fun retryAvoidsOnlyItsOwnFailedAddressAndKeepsOriginalDeadline() {
        val a = java.net.InetAddress.getByAddress(byteArrayOf(1, 2, 3, 4))
        val b = java.net.InetAddress.getByAddress(byteArrayOf(5, 6, 7, 8))
        assertEquals(listOf(b), dotRetryCandidates(listOf(a, b), a))
        assertEquals(listOf(a), dotRetryCandidates(listOf(a), a))
        assertEquals(listOf(a, b), dotRetryCandidates(listOf(a, b), null))
        assertEquals(1800, dotTcpConnectBudget(3200, true, false, true))
        assertEquals(2400, dotTcpConnectBudget(3200, true, false, false))
        assertEquals(900, dotTcpConnectBudget(900, true, false, true))
        assertEquals(2700, dotTcpConnectBudget(2700, true, true, true))
        assertEquals(1300, dotTcpConnectBudget(1300, false, false, true))
    }

    @Test fun recentConnectionReusedAndIdleAgeCountsFromLastSuccessfulReply() {
        var now = 100L
        val lane = DotLane({ false }) { now }
        val first = Any()
        val socket = tls()
        try {
            lane.begin(first)
            lane.attach(first, socket)
            now = 500L
            lane.finish(first, true)
            now = 10_499L
            val second = Any()
            lane.begin(second)
            val warm = lane.select(second, false)
            assertSame(socket, warm.cached)
            assertEquals(9_999L, warm.idleMs)
            assertEquals(10_399L, warm.ageMs)
            lane.finish(second, true)
            now += DOT_MAX_IDLE_MS
            val third = Any()
            lane.begin(third)
            val stale = lane.select(third, false)
            assertNull(stale.cached)
            assertSame(socket, stale.retired)
            assertEquals("IDLE_EXPIRED", stale.reason)
            stale.retired!!.close()
            assertTrue(socket.isClosed)
            lane.ensure(third)
            val replacement = tls()
            lane.attach(third, replacement)
            lane.finish(third, true)
            assertSame(replacement, lane.detach())
            replacement.close()
        } finally {
            lane.detach()?.close()
            socket.close()
        }
    }

    @Test fun adaptivePolicyIsBoundedAndRecoversWithoutBackgroundWork() {
        var now = 0L
        val policy = DotIdlePolicy(clock = { now })
        assertEquals(10_000L, policy.limitMs())
        assertFalse(policy.recordReusedEof())
        now = 120_001L
        assertFalse(policy.recordReusedEof()) // too far apart
        now += 1
        assertTrue(policy.recordReusedDisconnect()) // mixed EOF and socket disconnect
        assertEquals(5_000L, policy.limitMs())
        now += 299_999L
        assertEquals(5_000L, policy.limitMs())
        assertFalse(policy.recordReusedEof()) // extends strict window
        now += 300_000L
        assertEquals(10_000L, policy.limitMs())
        assertFalse(policy.recordReusedEof())
        now++
        assertTrue(policy.recordReusedEof())
        policy.reset()
        assertEquals(10_000L, policy.limitMs())
        assertFalse(policy.recordReusedEof())
    }

    @Test fun adaptiveLimitAppliesToOrdinaryLaneButNotBootstrap() {
        var now = 0L
        val normal = DotLane({ false }) { now }
        val bootstrap = DotLane({ false }, DOT_BOOTSTRAP_MAX_IDLE_MS) { now }
        val sockets = listOf(tls(), tls())
        try {
            for ((lane, socket) in listOf(normal, bootstrap).zip(sockets)) {
                val token = Any()
                lane.begin(token)
                lane.attach(token, socket)
                lane.finish(token, true)
            }
            now = 5000L
            val token = Any()
            normal.begin(token)
            val expired = normal.select(token, false, 5000L)
            assertEquals("IDLE_EXPIRED_ADAPTIVE", expired.reason)
            expired.retired!!.close()
            normal.finish(token, false)
            val bootToken = Any()
            bootstrap.begin(bootToken)
            assertSame(sockets[1], bootstrap.select(bootToken, false).cached)
            bootstrap.finish(bootToken, true)
        } finally {
            normal.detach()?.close()
            bootstrap.detach()?.close()
            sockets.forEach { it.close() }
        }
    }

    @Test fun bootstrapAndOrdinaryLanesRetireAtTenSeconds() {
        var now = 0L
        val bootstrap = DotLane({ false }, DOT_BOOTSTRAP_MAX_IDLE_MS) { now }
        val normal = DotLane({ false }) { now }
        val sockets = listOf(tls(), tls())
        try {
            for ((lane, socket) in listOf(bootstrap, normal).zip(sockets)) {
                val token = Any()
                lane.begin(token)
                lane.attach(token, socket)
                lane.finish(token, true)
            }
            val warm = Any()
            now = DOT_BOOTSTRAP_MAX_IDLE_MS - 1
            bootstrap.begin(warm)
            assertSame(sockets[0], bootstrap.select(warm, false).cached)
            // Simulate the same lease waiting on the socket without a successful reply.
            now++
            val retired = bootstrap.select(warm, false)
            assertEquals("IDLE_EXPIRED", retired.reason)
            assertSame(sockets[0], retired.retired)
            assertNull(retired.cached)
            retired.retired!!.close()
            bootstrap.ensure(warm)
            bootstrap.finish(warm, false)
            val token = Any()
            normal.begin(token)
            val regular = normal.select(token, false)
            assertEquals("IDLE_EXPIRED", regular.reason)
            assertSame(sockets[1], regular.retired)
            regular.retired!!.close()
            normal.finish(token, false)
        } finally {
            bootstrap.detach()?.close()
            normal.detach()?.close()
            sockets.forEach { it.close() }
        }
    }

    @Test fun retryOnDifferentIdleLaneForcesFreshSocketWithoutClosingOtherActiveLane() {
        val first = DotLane({ false }) { 1000L }
        val second = DotLane({ false }) { 1000L }
        val firstSocket = tls()
        val secondSocket = tls()
        val activeToken = Any()
        try {
            for ((lane, socket) in listOf(first to firstSocket, second to secondSocket)) {
                val warm = Any()
                lane.begin(warm)
                lane.attach(warm, socket)
                lane.finish(warm, true)
            }
            val slots = DotConnectionSlots(listOf(first, second))
            slots.withSlot(1000) { busy ->
                busy.begin(activeToken)
                assertSame(firstSocket, busy.select(activeToken, false).cached)
                slots.withSlot(1000) { retry ->
                    val token = Any()
                    retry.begin(token)
                    val selected = retry.select(token, true)
                    assertEquals("RETRY_FRESH", selected.reason)
                    assertNull(selected.cached)
                    assertSame(secondSocket, selected.retired)
                    selected.retired!!.close()
                    assertTrue(secondSocket.isClosed)
                    assertFalse(firstSocket.isClosed)
                    retry.ensure(token)
                    val replacement = tls()
                    retry.attach(token, replacement)
                    retry.finish(token, true)
                    retry.detach()?.close()
                }
                busy.ensure(activeToken)
                busy.finish(activeToken, true)
                assertFalse(firstSocket.isClosed)
            }
        } finally {
            first.detach()?.close()
            second.detach()?.close()
            firstSocket.close()
            secondSocket.close()
        }
    }

    @Test fun oldDeadlineAndNetworkLossDoNotLeaveAReusedStaleSocket() {
        val lane = DotLane({ false }) { 0L }
        val oldToken = Any()
        val freshToken = Any()
        val first = tls()
        val fresh = tls()
        try {
            lane.begin(oldToken)
            lane.attach(oldToken, first)
            lane.finish(oldToken, false)
            assertTrue(first.isClosed)
            lane.begin(freshToken)
            assertNull(lane.select(freshToken, false).cached)
            lane.attach(freshToken, fresh)
            lane.expire(oldToken)
            lane.ensure(freshToken)
            assertFalse(fresh.isClosed)
            lane.detach()?.close()
            assertTrue(fresh.isClosed)
            assertThrows(SocketTimeoutException::class.java) { lane.ensure(freshToken) }
            lane.finish(freshToken, false)
            val nextToken = Any()
            lane.begin(nextToken)
            assertNull(lane.select(nextToken, false).cached)
            lane.finish(nextToken, true)
        } finally { first.close(); fresh.close(); lane.detach()?.close() }
    }

    @Test fun watchdogMarksOnlyActiveLeaseBeforeClosingSocket() {
        val lane = DotLane({ false }) { 0L }
        val token = Any()
        val socket = tls()
        var marked = false
        try {
            lane.begin(token)
            lane.attach(token, socket)
            lane.expire(Any()) { fail("Stale lease must not mark deadline") }
            lane.expire(token) {
                assertFalse(socket.isClosed)
                marked = true
            }
            assertTrue(marked)
            assertTrue(socket.isClosed)
            assertEquals("DEADLINE_CANCELLED", dotFailureCategory(SocketException("closed"), marked))
            lane.expire(token) { fail("Invalidated lease must not mark twice") }
            lane.finish(token, false)
            val second = Any()
            lane.begin(second)
            lane.detach()
            lane.expire(second) { fail("Network-invalidated lease is not a deadline") }
            assertEquals("LANE_INVALIDATED", dotFailureCategory(DotLaneInvalidatedException()))
            lane.finish(second, false)
        } finally { socket.close(); lane.detach()?.close() }
    }

    @Test fun fixedFailureCategoriesSeparateTransportProtocolAndTlsWithoutSensitiveText() {
        val wrapped = SSLException("private host").apply { initCause(EOFException("private endpoint")) }
        val retryable = dotStreamFailure(wrapped, true, "RESPONSE")
        assertEquals("EOF", dotFailureCategory(retryable))
        assertEquals("TLS", dotFailureCategory(wrapped))
        assertEquals("SOCKET_IO", dotFailureCategory(SocketException("private host")))
        assertEquals("TIMEOUT", dotFailureCategory(SocketTimeoutException("private host")))
        assertEquals("TLS_HANDSHAKE", dotFailureCategory(SSLHandshakeException("private host")))
        assertEquals("TLS_HANDSHAKE", dotFailureCategory(SSLHandshakeException("private host"), true))
        assertEquals("TIMEOUT", dotFailureCategory(IOException(SocketTimeoutException("private host"))))
        assertEquals("NO_ROUTE", dotFailureCategory(java.net.NoRouteToHostException()))
        assertEquals("CONNECT_ERROR", dotFailureCategory(java.net.ConnectException()))
        assertEquals("DNS_SHORT", dotFailureCategory(DotDnsResponseException(DotDnsResponseFault.SHORT)))
        assertEquals("DNS_MISMATCH", dotFailureCategory(DotDnsResponseException(DotDnsResponseFault.MISMATCH)))
        assertEquals("OTHER_IO", dotFailureCategory(IOException("private host")))
    }
}
