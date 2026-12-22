package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class DotEndpointHealthTest {
    private val a = InetAddress.getByAddress(byteArrayOf(9,9,9,9))
    private val b = InetAddress.getByAddress(byteArrayOf(149.toByte(),112,112,112))
    private fun deadline(ms: Long = 1000) = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(ms)
    private fun quarantine(h: DotEndpointHealth, ip: InetAddress) {
        assertFalse(h.failure(h.acquire(listOf(ip), null, deadline())))
        assertTrue(h.failure(h.acquire(listOf(ip), null, deadline())))
    }

    @Test fun failedPathIsDeprioritizedAndHealthyAlternativeRemainsUsable() {
        var now = 100L
        val h = DotEndpointHealth { now }
        val stale = h.reuse(a)
        quarantine(h, a)
        assertFalse(h.success(stale))
        assertFalse(h.failure(stale))
        repeat(200) {
            val t = h.acquire(listOf(a,b), null, deadline())
            assertEquals(b, t.address)
            assertFalse(t.trial)
            h.success(t)
        }
        now += 1000
        val trial = h.acquire(listOf(a,b), null, deadline(), probe = true)
        assertEquals(a, trial.address)
        assertEquals(stale.slot, trial.slot)
        assertTrue(trial.trial)
        assertTrue(h.success(trial))
        assertNotNull(h.reuse(a))
    }

    @Test fun simultaneousDegradationCannotBlockIndependentProbeOrData() {
        // Recreate the 2.7.6 dead period: both paths in cooldown, and a
        // data trial is still outstanding on each. There must be no gate.
        val h = DotEndpointHealth { 100L }
        quarantine(h,a)
        quarantine(h,b)
        val heldA = h.acquire(listOf(a,b), null, deadline())
        val heldB = h.acquire(listOf(a,b), a, deadline())
        assertTrue(heldA.trial)
        assertTrue(heldB.trial)
        assertNotEquals(heldA.address, heldB.address)
        val pool = Executors.newFixedThreadPool(24)
        val start = CountDownLatch(1)
        val finished = AtomicInteger()
        try {
            val tasks = List(48) {
                pool.submit {
                    start.await()
                    val fallback = h.acquire(listOf(a,b), null, deadline(500))
                    assertFalse(fallback.trial)
                    // Non-owner failures cannot keep a path quarantined.
                    assertFalse(h.failure(fallback))
                    finished.incrementAndGet()
                }
            }
            start.countDown()
            tasks.forEach { it.get(3, TimeUnit.SECONDS) }
            assertEquals(48, finished.get())
            val probe = h.acquire(listOf(a,b), null, deadline(500), probe = true)
            assertTrue(h.success(probe))
            assertEquals(probe.address, h.acquire(listOf(a,b), null, deadline()).address)
            // The late result of the original trial cannot undo restoration.
            val stale = if (heldA.address == probe.address) heldA else heldB
            assertFalse(h.failure(stale))
        } finally { pool.shutdownNow() }
    }

    @Test fun validEstablishedStreamCanRestoreADeprioritizedEndpoint() {
        val h = DotEndpointHealth { 100L }
        quarantine(h,a)
        assertTrue(h.success(h.reuse(a)))
        assertEquals(a, h.acquire(listOf(a,b), null, deadline()).address)
    }

    @Test fun retryAvoidsFailedPathButDoesNotWaitWhenOnlyOtherPathIsQuarantined() {
        val h = DotEndpointHealth()
        assertEquals(b, h.acquire(listOf(a,b), a, deadline()).address)
        quarantine(h,b)
        assertEquals(a, h.acquire(listOf(a,b), a, deadline()).address)
    }

    @Test fun cancelledTrialDoesNotRequarantineOrInvalidateIndependentReply() {
        val h = DotEndpointHealth { 100L }
        quarantine(h,a)
        val trial = h.acquire(listOf(a), null, deadline())
        val fallback = h.reuse(a)
        h.cancel(trial)
        assertFalse(h.failure(trial))
        val next = h.acquire(listOf(a), null, deadline())
        assertTrue(next.trial)
        assertFalse(h.failure(trial))
        assertTrue(h.success(fallback))
        h.reset()
        assertFalse(h.success(next))
        assertFalse(h.failure(next))
        assertNotNull(h.reuse(a))
    }

    @Test fun expiredDeadlineCannotStartANewConnection() {
        val h = DotEndpointHealth()
        assertThrows(DotEndpointUnavailable::class.java) {
            h.acquire(listOf(a,b), null, System.nanoTime() - 1)
        }
    }

    @Test fun waitingForRecoveryUsesOnlyRemainingOriginalBudget() {
        var clock = 0L
        val budgets = mutableListOf<Long>()
        val transport = object: Transport {
            override val lastProtocol = "DoT"
            override fun query(message: ByteArray): ByteArray = error("unbounded")
            override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
                budgets.add(timeoutMs)
                if (budgets.size == 1) {
                    clock += timeoutMs
                    throw DotEndpointUnavailable()
                }
                return message
            }
            override fun retryQuery(message: ByteArray, timeoutMs: Long): ByteArray = error("not a socket retry")
            override fun shutdown() = Unit
        }
        val q = byteArrayOf(1)
        assertArrayEquals(q, queryDohWithBudget(transport, q, 4500, { clock }) { false })
        assertEquals(listOf(3200L, 1300L), budgets)
    }
}
