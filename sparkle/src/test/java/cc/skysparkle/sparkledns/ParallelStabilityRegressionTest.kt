package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class ParallelStabilityRegressionTest {
    @Test fun clusteredFailuresConstrainFreshAndParallelRequestsThenRecover() {
        var now = 100L
        val pressure = DotPressure({ now })
        assertEquals(12 to 4, pressure.limits())
        assertFalse(pressure.disconnect())
        now += 20
        assertFalse(pressure.disconnect())
        now += 20
        assertTrue(pressure.disconnect())
        assertEquals(12 to 2, pressure.limits())
        repeat(3) { assertFalse(pressure.success()) }
        now += 600
        assertTrue(pressure.success())
        assertEquals(12 to 4, pressure.limits())
    }

    @Test fun concurrentFirstAndRetryAttemptsShareBoundedFreshSlots() {
        val pressure = DotPressure()
        repeat(3) { pressure.disconnect() }
        val executor = Executors.newFixedThreadPool(24)
        val start = CountDownLatch(1)
        val active = AtomicInteger()
        val fresh = AtomicInteger()
        val peak = AtomicInteger()
        val peakFresh = AtomicInteger()
        try {
            val tasks = List(48) {
                executor.submit {
                    start.await()
                    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                    pressure.acquire(deadline)
                    val running = active.incrementAndGet()
                    peak.updateAndGet { maxOf(it, running) }
                    try {
                        pressure.acquire(deadline, newConnection = true)
                        try {
                            val concurrent = fresh.incrementAndGet()
                            peakFresh.updateAndGet { maxOf(it, concurrent) }
                            Thread.sleep(5)
                        } finally {
                            fresh.decrementAndGet()
                            pressure.release(newConnection = true)
                        }
                    } finally {
                        active.decrementAndGet()
                        pressure.release()
                    }
                }
            }
            start.countDown()
            tasks.forEach { it.get(8, TimeUnit.SECONDS) }
            assertTrue(peak.get() in 1..12)
            assertTrue(peakFresh.get() in 1..2)
            assertEquals(0, active.get())
            assertEquals(0, fresh.get())
        } finally { executor.shutdownNow() }
    }

    @Test fun admissionTimeoutUsesOnlyRemainingBudgetAndDoesNotForceFreshSocket() {
        val pressure = DotPressure(normal = 1, normalFresh = 1)
        pressure.acquire(System.nanoTime() + TimeUnit.SECONDS.toNanos(1))
        try {
            assertThrows(DotAdmissionTimeout::class.java) {
                pressure.acquire(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(20))
            }
        } finally { pressure.release() }
        assertEquals("ADMISSION_TIMEOUT", dotFailureCategory(DotAdmissionTimeout()))
        var clock = 0L
        val budgets = mutableListOf<Long>()
        val transport = object: Transport {
            override val lastProtocol = "DoT"
            override fun query(message: ByteArray): ByteArray = error("unbounded")
            override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
                budgets.add(timeoutMs)
                if (budgets.size == 1) {
                    clock += timeoutMs
                    throw DotAdmissionTimeout()
                }
                return message
            }
            override fun retryQuery(message: ByteArray, timeoutMs: Long): ByteArray = error("not a socket fault")
            override fun shutdown() = Unit
        }
        val q = byteArrayOf(1)
        assertArrayEquals(q, queryDohWithBudget(transport, q, 4500, { clock }) { false })
        assertEquals(listOf(3200L, 1300L), budgets)
    }

    @Test fun localDeadlineAndStaleStreamDoNotPoisonEndpointHealth() {
        for (phase in listOf("TCP_CONNECT", "TLS_HANDSHAKE", "REQUEST", "RESPONSE")) {
            assertFalse(dotPathFault(phase, "DEADLINE_CANCELLED", false, true))
            assertFalse(dotPathFault(phase, "EOF", true, true))
            assertFalse(dotPathFault(phase, "TLS_CERT", false, true))
            assertFalse(dotPathFault(phase, "TIMEOUT", false, false))
        }
        assertFalse(dotPathFault("RESPONSE", "TIMEOUT", false, true))
        assertFalse(dotPathFault("TLS_HANDSHAKE", "TIMEOUT", false, true))
        assertFalse(dotPathFault("FRESH_ADMISSION", "SOCKET_IO", false, true))
        assertTrue(dotPathFault("TCP_CONNECT", "TIMEOUT", false, true))
        assertTrue(dotPathFault("TCP_CONNECT", "CONNECT_ERROR", false, true))
        assertTrue(dotPathFault("RESPONSE", "EOF", false, true))
    }

    @Test fun freshHandshakeSlotsAreIndependentOfSlowDnsResponses() {
        val pressure = DotPressure()
        repeat(3) { pressure.disconnect() }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
        // Keep 12 data exchanges in flight. A pressure change must not
        // compress all data to three lanes or all handshakes to one.
        repeat(12) {
            pressure.acquire(deadline)
            pressure.acquire(deadline, newConnection = true)
            pressure.release(newConnection = true) // TLS authenticated
            // The DNS response has not yet arrived.
        }
        repeat(12) { pressure.release() }
        pressure.acquire(deadline, newConnection = true)
        pressure.acquire(deadline, newConnection = true)
        try {
            assertThrows(DotAdmissionTimeout::class.java) {
                pressure.acquire(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(20), newConnection = true)
            }
        } finally {
            pressure.release(newConnection = true)
            pressure.release(newConnection = true)
        }
    }

    @Test fun probeUsesDedicatedPathAndFreshRecoveryWithinOriginalBudget() {
        val calls = mutableListOf<Boolean>()
        val transport = object: Transport {
            override val lastProtocol = "DoT"
            override fun query(message: ByteArray): ByteArray = error("ordinary path")
            override fun probeQuery(message: ByteArray, timeoutMs: Long, fresh: Boolean): ByteArray {
                calls.add(fresh)
                assertTrue(timeoutMs <= 4500)
                return message
            }
            override fun shutdown() = Unit
        }
        val q = byteArrayOf(1)
        assertArrayEquals(q, queryDohWithBudget(transport, q, 4500, { 0L }, { false }, true, true))
        assertEquals(listOf(true), calls)
    }

    private fun packet(seq: Int, bytes: ByteArray, flags: Int = Ipv4TcpPacket.ACK) =
        Ipv4TcpPacket(1, 2, 12345, 443, seq, 0, flags, 16384, bytes)

    @Test fun retransmissionsDoNotFillUploadBufferAndWindowOpensAfterWrite() {
        val queue = TcpUploadQueue(100, maxBytes = 8, maxPackets = 2)
        assertEquals(TcpUploadQueue.Result.ACCEPTED, queue.offer(packet(100, byteArrayOf(1,2,3,4))))
        repeat(50) { assertEquals(TcpUploadQueue.Result.DUPLICATE, queue.offer(packet(100, byteArrayOf(1,2,3,4)))) }
        assertEquals(4, queue.window())
        assertEquals(TcpUploadQueue.Result.GAP, queue.offer(packet(105, byteArrayOf(6))))
        assertEquals(TcpUploadQueue.Result.ACCEPTED, queue.offer(packet(102, byteArrayOf(3,4,5,6,7,8))))
        assertEquals(108, queue.expected)
        assertEquals(0, queue.window())
        assertEquals(TcpUploadQueue.Result.FULL, queue.offer(packet(108, byteArrayOf(9))))
        val first = requireNotNull(queue.poll(10))
        assertEquals(0, queue.window()) // writing is still in-flight
        queue.consumed(first)
        assertEquals(4, queue.window())
        val second = requireNotNull(queue.poll(10))
        assertArrayEquals(byteArrayOf(5,6,7,8), second.payload)
        queue.consumed(second)
        assertEquals(8, queue.window())
    }

    @Test fun uploadSequenceWrapAndFinAreAcceptedOnce() {
        val q = TcpUploadQueue(Int.MAX_VALUE, maxBytes = 8)
        val p = packet(Int.MAX_VALUE, byteArrayOf(1, 2), Ipv4TcpPacket.FIN or Ipv4TcpPacket.ACK)
        assertEquals(TcpUploadQueue.Result.ACCEPTED, q.offer(p))
        assertEquals(Int.MIN_VALUE + 2, q.expected)
        assertEquals(TcpUploadQueue.Result.DUPLICATE, q.offer(p))
        q.consumed(requireNotNull(q.poll(10)))
        assertEquals(0, q.window())
    }

    @Test fun coalescedTransportFailureRemainsResolverFailure() {
        val ledger = DiagnosisLedger(0, 1000, 0)
        ledger.query(10, "DoT", QueryStatus.FAILED, 10, DnsReplyOrigin.RESOLVER_FAILURE.followerFailureSource)
        val result = ledger.snapshot(20).dot
        assertEquals(1L, result.resolverFailed)
        assertEquals(0L, result.localFailed)
        assertEquals(0L, result.otherServfail)
    }

    @Test fun serviceFilterAttributionPreservesPublicHostsWithoutPrivateSubdomains() {
        assertEquals("ws.chatgpt.com", diagnosticBlockedHost("ws.chatgpt.com"))
        assertEquals("CONTENT-SUBDOMAIN", diagnosticBlockedHost("private-id.oaiusercontent.com"))
        assertNull(diagnosticBlockedHost("chatgpt.com.example"))
        assertEquals("HaGeZi Multi PRO", diagnosticFilterLabel("HaGeZi Multi PRO"))
        assertEquals("FILTER_TITLE_REDACTED", diagnosticFilterLabel("https://example.org/private"))
        val ledger = DiagnosisLedger(0, 1000, 0)
        ledger.blockedService(10, "DoT", "ws.chatgpt.com:A:HaGeZi Multi PRO")
        repeat(4100) { ledger.detail(12, "DoT", "transport", "OTHER", null) }
        val snapshot = ledger.snapshot(20)
        assertEquals(1L, snapshot.blockedServiceSources["DoT:ws.chatgpt.com:A:HaGeZi Multi PRO"] ?: -1L)
        assertEquals(0L, snapshot.dot.blocked)
    }
}
