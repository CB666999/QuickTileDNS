package cc.skysparkle.sparkledns

import java.io.IOException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException
import org.junit.Assert.*
import org.junit.Test

class SamsungDohRecoveryRegressionTest {
    @Test fun staleMultiplexedSocketLeavesEnoughBudgetForFreshAuthenticatedPath() {
        var clock = 0L
        var attempts = 0
        val limits = mutableListOf<Long>()
        val transport = object : Transport {
            override val lastProtocol: String? = "h2"
            override fun firstAttemptBudget(remaining: Long) =
                dohFirstAttemptBudget(remaining, warm = true, alternate = true)
            override fun query(message: ByteArray): ByteArray = error("Unbounded query")
            override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
                limits += timeoutMs
                attempts++
                if (attempts == 1) {
                    clock += timeoutMs
                    throw SocketTimeoutException("stale")
                }
                // Simulate a fresh mobile TCP + TLS + DNS path needing >1.3s.
                assertTrue("Fresh attempt must retain enough of the original deadline", timeoutMs >= 2200)
                clock += 2200
                return message
            }
            override fun shutdown() = Unit
        }
        val payload = byteArrayOf(1,2,3)
        assertArrayEquals(payload, queryDohWithBudget(transport, payload, 4500, { clock }) { false })
        assertEquals(listOf(1800L, 2700L), limits)
        assertEquals(4000L, clock)
    }

    @Test fun alternatePathDoesNotChangeHostnameOrPublishNonIpv4Address() {
        val dns = BootstrapDns(listOf("45.90.28.0", "45.90.30.0"), "dns.nextdns.io")
        val generations = ConnectionGenerations({ Any() }, {})
        val old = generations.acquire()
        assertEquals(listOf("45.90.28.0", "45.90.30.0"), dns.lookup("dns.nextdns.io").map { it.hostAddress })
        assertTrue(generations.rotateIfCurrent(old) { dns.rotateAfterFailure() })
        repeat(30) { assertFalse(generations.rotateIfCurrent(old) { dns.rotateAfterFailure() }) }
        assertEquals(listOf("45.90.30.0", "45.90.28.0"), dns.lookup("dns.nextdns.io").map { it.hostAddress })
        try { dns.lookup("other.example"); fail("Unexpected hostname accepted") }
        catch (_: UnknownHostException) { }
    }

    @Test fun authenticatedHttpRejectionDoesNotRotateOrRetry() {
        val rejection = DohResponseException("HTTP response rejected")
        assertFalse(rotateDohPath(classifyDohFailure(rejection)))
        assertFalse(rotateDohPath(classifyDohFailure(SSLException("test"))))
        assertFalse(rotateDohPath(classifyDohFailure(UnknownHostException("test"))))
        assertTrue(rotateDohPath(classifyDohFailure(SocketTimeoutException("test"))))
        var attempts = 0
        val transport = object : Transport {
            override val lastProtocol: String? = "h2"
            override fun query(message: ByteArray): ByteArray { attempts++; throw rejection }
            override fun shutdown() = Unit
        }
        try {
            queryDohWithBudget(transport, byteArrayOf(1), 4500, { 0L }) { false }
            fail("Rejection must propagate")
        } catch (e: IOException) { assertSame(rejection, e) }
        assertEquals(1, attempts)
    }

    @Test fun blockedAndCachedLaneContinuesWithAllUpstreamWorkersAndQueueOccupied() {
        val upstream = createDnsExecutor(true)
        val local = createLocalDnsExecutor()
        val busy = CountDownLatch(1)
        val finished = CountDownLatch(2)
        try {
            repeat(upstream.corePoolSize + DOH_QUEUE_CAPACITY) {
                upstream.execute { try { busy.await() } catch (_: InterruptedException) {} }
            }
            assertEquals(DOH_QUEUE_CAPACITY, upstream.queue.size)
            local.execute { finished.countDown() }
            local.execute { finished.countDown() }
            assertTrue("Local decisions must not wait behind network stalls", finished.await(3, TimeUnit.SECONDS))
            val gate = ResolverProbeGate()
            assertEquals("recovered", gate.tryRun { "recovered" })
            assertEquals(DOH_QUEUE_CAPACITY, upstream.queue.size)
        } finally {
            busy.countDown()
            local.shutdownNow()
            upstream.shutdownNow()
        }
    }

    @Test fun newerRecoveryCannotBeOverwrittenByDelayedOldFailure() {
        val health = OrderedResolverHealth<String>()
        val old = health.begin()
        val failed = health.begin()
        assertEquals(OrderedResolverHealth.Change.CHANGED, health.publish(failed, "DEADLINE"))
        val recovered = health.begin()
        assertEquals(OrderedResolverHealth.Change.CHANGED, health.publish(recovered, "OK"))
        assertEquals(OrderedResolverHealth.Change.STALE, health.publish(old, "DEADLINE"))
        assertEquals("OK", health.get())
        assertEquals(OrderedResolverHealth.Change.STALE, health.publish(failed, "DEADLINE"))
    }

    @Test fun onlyOneProbeAndSkipDoesNotPostponeRecovery() {
        val gate = ResolverProbeGate()
        val backoff = DnsRecoveryBackoff()
        val hold = CountDownLatch(1)
        val entered = CountDownLatch(1)
        val thread = Thread {
            gate.tryRun { entered.countDown(); hold.await(3, TimeUnit.SECONDS); "done" }
        }
        thread.start()
        try {
            assertTrue(entered.await(3, TimeUnit.SECONDS))
            repeat(20) {
                assertNull(gate.tryRun { error("Concurrent probe launched") })
                backoff.completed(RecoveryProbeResult.SKIPPED)
                assertEquals(1000L, backoff.delay())
            }
        } finally { hold.countDown(); thread.join(3000) }
        assertEquals("OK", gate.tryRun { "OK" })
        for (i in 0..10) backoff.completed(RecoveryProbeResult.FAILED)
        assertEquals(4000L, backoff.delay())
        backoff.completed(RecoveryProbeResult.OK)
        assertEquals(1000L, backoff.delay())
    }

    @Test fun detailCountersSurviveEventEvictionAndDoNotCreateQueryResults() {
        val ledger = DiagnosisLedger(0, 100_000, 0)
        repeat(4500) { ledger.detail(it.toLong(), "DoH", "local-dns", "QUEUE_DEADLINE", 4500) }
        ledger.detail(5000, "DoH", "transport", "TLS_HANDSHAKE:TIMEOUT", 1800)
        val state = ledger.snapshot(5001)
        assertEquals(4500L, state.details["DoH:local-dns:QUEUE_DEADLINE"] ?: -1L)
        assertEquals(1L, state.details["DoH:transport:TLS_HANDSHAKE:TIMEOUT"] ?: -1L)
        assertEquals(0L, state.doh.total)
        assertEquals(4096, state.events.size)
        assertEquals(405L, state.dropped)
    }
}
