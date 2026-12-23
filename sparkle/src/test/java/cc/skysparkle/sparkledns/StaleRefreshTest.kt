package cc.skysparkle.sparkledns

import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StaleRefreshTest {
    private fun servfail(vararg codes: Int): ByteArray {
        val base = DnsMessage.servfail(DnsMessage.buildQuery("example.org"))!!
        if (codes.isEmpty()) return base
        val opt = byteArrayOf(0, 0, 41, 4, 208.toByte(), 0, 0, 0, 0, 0, 0)
        put16(opt, 9, 6 * codes.size)
        val options = codes.flatMap { code ->
            listOf(0.toByte(), 15.toByte(), 0.toByte(), 2.toByte(), (code shr 8).toByte(), code.toByte())
        }.toByteArray()
        put16(base, 10, 1)
        return base + opt + options
    }

    @Test fun unreachableAuthorityAllowsStaleAnswer() {
        assertTrue(staleAllowedAfterServfail(servfail(22)))
        assertTrue(staleAllowedAfterServfail(servfail(23)))
        assertTrue(staleAllowedAfterServfail(servfail(0, 22)))
    }

    @Test fun dnssecFailureIsNeverReplacedByAnOlderAnswer() {
        for (code in listOf(1, 2, 5, 6, 7, 8, 9, 10, 11, 12)) {
            assertFalse("EDE $code", staleAllowedAfterServfail(servfail(code)))
            assertFalse("EDE $code + 22", staleAllowedAfterServfail(servfail(22, code)))
        }
    }

    @Test fun policyBlockIsNeverReplacedByAnOlderAnswer() {
        for (code in 15..18) assertFalse("EDE $code", staleAllowedAfterServfail(servfail(22, code)))
    }

    @Test fun unknownCauseKeepsTheServfail() {
        assertFalse(staleAllowedAfterServfail(servfail()))
        assertFalse(staleAllowedAfterServfail(servfail(0)))
        assertFalse(staleAllowedAfterServfail(DnsMessage.buildQuery("example.org")))
    }

    @Test fun onlyOneRefreshPerNameRunsAtATime() {
        val queued = mutableListOf<Runnable>()
        val refresher = StaleRefresher(Executor { queued += it })
        var runs = 0
        assertTrue(refresher.schedule("a/1") { runs++ })
        assertFalse(refresher.schedule("a/1") { runs++ })
        assertTrue(refresher.schedule("b/1") { runs++ })
        assertEquals(2, refresher.pending())
        queued.forEach { it.run() }
        assertEquals(2, runs)
        assertEquals(0, refresher.pending())
        assertTrue(refresher.schedule("a/1") { runs++ })
    }

    @Test fun refreshWorkIsBounded() {
        val refresher = StaleRefresher(Executor { }, limit = 3)
        repeat(3) { assertTrue(refresher.schedule("n$it/1") { }) }
        assertFalse(refresher.schedule("extra/1") { })
        assertEquals(3, refresher.pending())
    }

    @Test fun rejectedOrFailingWorkReleasesTheName() {
        val rejecting = StaleRefresher(Executor { throw RejectedExecutionException("full") })
        assertFalse(rejecting.schedule("a/1") { })
        assertEquals(0, rejecting.pending())

        val direct = StaleRefresher(Executor { it.run() })
        runCatching { direct.schedule("b/1") { error("resolver down") } }
        assertEquals(0, direct.pending())
    }

    @Test fun realExecutorStaysSmall() {
        val pool = createStaleRefreshExecutor()
        try {
            assertEquals(1, pool.maximumPoolSize)
            assertEquals(32, pool.queue.remainingCapacity())
        } finally { pool.shutdownNow() }
    }
}
