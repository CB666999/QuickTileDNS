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

    @Test fun failedPathIsIsolatedAndHealthyAlternativeRemainsUsable() {
        var now = 100L
        val h = DotEndpointHealth { now }
        val stale = h.reuse(a)!!
        quarantine(h, a)
        assertNull(h.reuse(a))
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

    @Test fun repeatedFreshEofFromBothEndpointsAllowsOneTrialPerPath() {
        var now = 0L
        val h = DotEndpointHealth { now }
        quarantine(h,a)
        quarantine(h,b)
        now += 1000
        val pool = Executors.newFixedThreadPool(24)
        val start = CountDownLatch(1)
        val acquired = CountDownLatch(2)
        val done = CountDownLatch(1)
        val trials = AtomicInteger()
        val timedOut = AtomicInteger()
        try {
            val tasks = List(48) {
                pool.submit {
                    start.await()
                    try {
                        val t = h.acquire(listOf(a,b), null, deadline(180))
                        assertTrue(t.trial)
                        trials.incrementAndGet()
                        acquired.countDown()
                        done.await(3, TimeUnit.SECONDS)
                        h.failure(t)
                    } catch (_: DotEndpointUnavailable) {
                        timedOut.incrementAndGet()
                    }
                }
            }
            start.countDown()
            assertTrue(acquired.await(3, TimeUnit.SECONDS))
            // The held trials prevent every other current and queued caller
            // from opening a fresh TLS connection during this simulated outage.
            val waitUntil = deadline(3000)
            while (timedOut.get() < 46 && System.nanoTime() < waitUntil) Thread.sleep(5)
            assertEquals(46, timedOut.get())
            assertEquals(2, trials.get())
            done.countDown()
            tasks.forEach { it.get(3, TimeUnit.SECONDS) }
            now += 1999
            assertThrows(DotEndpointUnavailable::class.java) {
                h.acquire(listOf(a,b), null, deadline(20))
            }
            now++
            val recovered = h.acquire(listOf(a,b), null, deadline())
            assertTrue(recovered.trial)
            assertTrue(h.success(recovered))
            assertNotNull(h.reuse(recovered.address))
        } finally {
            done.countDown()
            pool.shutdownNow()
        }
    }

    @Test fun retryAvoidsFailedPathButDoesNotWaitWhenOnlyOtherPathIsQuarantined() {
        val h = DotEndpointHealth()
        assertEquals(b, h.acquire(listOf(a,b), a, deadline()).address)
        quarantine(h,b)
        assertEquals(a, h.acquire(listOf(a,b), a, deadline()).address)
    }

    @Test fun cancelledTrialAndNetworkResetCannotPoisonNewPath() {
        var now = 0L
        val h = DotEndpointHealth { now }
        quarantine(h,a)
        now += 1000
        val trial = h.acquire(listOf(a), null, deadline())
        h.cancel(trial)
        assertNull(h.reuse(a))
        assertFalse(h.failure(trial))
        h.reset()
        assertFalse(h.success(trial))
        assertFalse(h.failure(trial))
        assertNotNull(h.reuse(a))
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
