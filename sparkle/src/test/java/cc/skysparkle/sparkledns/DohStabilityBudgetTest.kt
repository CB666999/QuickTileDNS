package cc.skysparkle.sparkledns

import java.io.IOException
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.RejectedExecutionException
import javax.net.ssl.SSLException
import org.junit.Assert.*
import org.junit.Test

class DohStabilityBudgetTest {
    private class Clock { var now = 0L }
    private class DelayedTransport(
        val clock: Clock,
        private val delays: List<Long>,
        private val firstError: IOException = SocketTimeoutException("test"),
    ) : Transport {
        val budgets = mutableListOf<Long>()
        var resets = 0
        override val lastProtocol: String? = "DoH"
        override fun query(message: ByteArray): ByteArray = error("Unbounded query")
        override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
            val delay = delays[budgets.size]
            budgets += timeoutMs
            clock.now += delay
            if (budgets.size == 1) throw firstError
            return message
        }
        override fun prepareRetry() { resets++ }
        override fun shutdown() = Unit
    }

    @Test fun delayedFirstAttemptLeavesOnlyRemainingBudgetForRetry() {
        val clock = Clock()
        val transport = DelayedTransport(clock, listOf(3200, 1000))
        val query = byteArrayOf(1, 2, 3)
        assertArrayEquals(query, queryDohWithBudget(transport, query, 4500, { clock.now }) { false })
        assertEquals(listOf(3200L, 1300L), transport.budgets)
        assertEquals(4200L, clock.now)
        assertEquals(1, transport.resets)
    }

    @Test fun exhaustedBudgetNeverStartsAnotherConnection() {
        val clock = Clock()
        val transport = DelayedTransport(clock, listOf(4500))
        try {
            queryDohWithBudget(transport, byteArrayOf(1), 4500, { clock.now }) { false }
            fail("Expected timeout")
        } catch (_: SocketTimeoutException) { }
        assertEquals(listOf(3200L), transport.budgets)
        assertEquals(0, transport.resets)
    }

    @Test fun queueWaitReducesNetworkTimeAndLateReplyIsRejected() {
        val clock = Clock()
        val transport = DelayedTransport(clock, listOf(400, 1500))
        val remaining = remainingDohBudget(1000, 4000)
        assertEquals(1500L, remaining)
        try {
            queryDohWithBudget(transport, byteArrayOf(1), remaining, { clock.now }) { false }
            fail("Expected late response rejection")
        } catch (_: SocketTimeoutException) { }
        assertEquals(listOf(1500L, 1100L), transport.budgets)
        assertEquals(0L, remainingDohBudget(1000, 7000))
    }

    @Test fun tlsFailureNeverRetriesOrDowngrades() {
        val clock = Clock()
        val tls = SSLException("test")
        val transport = DelayedTransport(clock, listOf(50), tls)
        try {
            queryDohWithBudget(transport, byteArrayOf(1), 4500, { clock.now }) { false }
            fail("Expected TLS failure")
        } catch (e: SSLException) { assertSame(tls, e) }
        assertEquals(0, transport.resets)
        assertEquals(1, transport.budgets.size)
    }

    @Test fun saturatedWorkerPoolRejectsInsteadOfAccumulatingHundredsOfQueries() {
        val executor = createDnsExecutor(true)
        val hold = CountDownLatch(1)
        try {
            repeat(executor.corePoolSize + DOH_QUEUE_CAPACITY) {
                executor.execute { try { hold.await() } catch (_: InterruptedException) { } }
            }
            assertEquals(DOH_QUEUE_CAPACITY, executor.queue.size)
            try {
                executor.execute { }
                fail("Expected bounded queue rejection")
            } catch (_: RejectedExecutionException) { }
        } finally {
            hold.countDown()
            executor.shutdownNow()
        }
    }

    @Test fun recoveryBackoffIsBoundedAndResetsAfterSuccess() {
        val backoff = DnsRecoveryBackoff()
        assertEquals(listOf(1000L, 2000L, 4000L, 8000L, 8000L, 8000L),
            List(6) { backoff.delay().also { backoff.completed(RecoveryProbeResult.FAILED) } })
        backoff.completed(RecoveryProbeResult.SKIPPED)
        assertEquals(8000L, backoff.delay())
        backoff.completed(RecoveryProbeResult.OK)
        assertEquals(1000L, backoff.delay())
    }

    @Test fun tunWriteFailureRequiresConsecutiveFailuresAndSuccessResetsCount() {
        val gate = TunWriteFailures()
        assertFalse(gate.failed())
        assertFalse(gate.failed())
        gate.success()
        assertFalse(gate.failed())
        assertFalse(gate.failed())
        assertTrue(gate.failed())
        assertTrue(gate.failed())
        gate.success()
        assertFalse(gate.failed())
    }

    @Test fun onlyVerifiedFilterSnapshotWithExactEnabledSetCanSurviveRefreshFailure() {
        val previous = setOf("a", "b")
        assertTrue(mayRetainFilterSnapshot(true, false, previous, previous))
        assertFalse(mayRetainFilterSnapshot(false, false, previous, previous))
        assertFalse(mayRetainFilterSnapshot(true, true, previous, previous))
        assertFalse(mayRetainFilterSnapshot(true, false, previous, previous + "c"))
        assertFalse(mayRetainFilterSnapshot(true, false, previous, setOf("a")))
    }
}
