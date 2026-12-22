package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class DotFreshRecoveryTest {
    private fun deadline(ms: Long = 1_000L) = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(ms)
    private val loss = DotFreshRecovery.Outcome.STREAM_LOSS
    private val answer = DotFreshRecovery.Outcome.ANSWER
    private val other = DotFreshRecovery.Outcome.OTHER
    private val none = DotFreshRecovery.Change.NONE
    private fun paced(r: DotFreshRecovery) {
        val attempts = List(3) { r.acquire(deadline()) }
        assertEquals(none, r.finish(attempts[0], loss))
        assertEquals(none, r.finish(attempts[1], loss))
        assertEquals(DotFreshRecovery.Change.PACED, r.finish(attempts[2], loss))
    }
    private fun assertDeadline(r: DotFreshRecovery) {
        try {
            r.acquire(deadline(15L))
            fail("A second fresh attempt escaped the recovery window")
        } catch (_: DotAdmissionTimeout) { }
    }

    @Test fun normalParallelLoadAndValidNegativeDnsRepliesAreNotPaced() {
        val r = DotFreshRecovery { 10L }
        val attempts = List(24) { r.acquire(deadline()) }
        attempts.forEach { assertFalse(it.trial); assertEquals(none, r.finish(it, answer)) }
        repeat(24) { assertEquals(none, r.finish(r.acquire(deadline()), other)) }
        assertFalse(r.acquire(deadline()).trial)
    }

    @Test fun repeatedFreshEofPacesAllEndpointsAndDrainsExistingAttempts() {
        var now = 100L
        val r = DotFreshRecovery { now }
        val stale = r.acquire(deadline())
        paced(r)
        assertDeadline(r)
        now += 1_000L
        assertDeadline(r) // existing normal fresh attempt has not completed
        assertEquals(none, r.finish(stale, answer))
        val trial = r.acquire(deadline())
        assertTrue(trial.trial)
        // A whole wave of simultaneous retries cannot start additional streams.
        val pool = Executors.newFixedThreadPool(12)
        val start = CountDownLatch(1)
        try {
            val tasks = List(24) { pool.submit { start.await(); assertDeadline(r) } }
            start.countDown()
            tasks.forEach { it.get(3, TimeUnit.SECONDS) }
        } finally { pool.shutdownNow() }
        assertEquals(none, r.finish(trial, loss))
        assertDeadline(r)
        now += 250L
        val failedAgain = r.acquire(deadline())
        assertTrue(failedAgain.trial)
        assertEquals(none, r.finish(failedAgain, loss))
        now += 250L
        assertDeadline(r)
        now += 250L
        assertEquals(none, r.finish(r.acquire(deadline()), answer))
        assertEquals(DotFreshRecovery.Change.RESTORED, r.finish(r.acquire(deadline()), answer))
        val recovered = List(24) { r.acquire(deadline()) }
        assertTrue(recovered.none { it.trial })
        recovered.forEach { r.finish(it, answer) }
    }

    @Test fun isolatedLossesDoNotActivatePacing() {
        var now = 10L
        val r = DotFreshRecovery { now }
        repeat(12) {
            assertEquals(none, r.finish(r.acquire(deadline()), loss))
            now += 5_001L
        }
        assertFalse(r.acquire(deadline()).trial)
    }

    @Test fun failedOrCancelledTrialCannotLeaveGateHeld() {
        var now = 10L
        val r = DotFreshRecovery { now }
        paced(r)
        now += 250L
        val t = r.acquire(deadline())
        assertEquals(none, r.finish(t, other))
        assertDeadline(r)
        now += 250L
        assertTrue(r.acquire(deadline()).trial)
    }

    @Test fun resetInvalidatesOldTicketsWithoutBlockingNewGeneration() {
        var now = 10L
        val r = DotFreshRecovery { now }
        paced(r)
        now += 250L
        val stale = r.acquire(deadline())
        r.reset()
        val fresh = List(12) { r.acquire(deadline()) }
        assertTrue(fresh.none { it.trial })
        repeat(10) { assertEquals(none, r.finish(stale, loss)) }
        fresh.forEach { r.finish(it, answer) }
        assertFalse(r.acquire(deadline()).trial)
    }
}
