package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch

class DnsInflightTest {
    @Test fun ordinaryKeyIgnoresOnlyTransactionId() {
        val a = DnsMessage.buildQuery("example.org")
        val b = a.copyOf().apply { this[0] = (this[0].toInt() xor 1).toByte() }
        val key = ordinaryDnsWireKey(a)
        assertNotNull(key)
        assertEquals(key, ordinaryDnsWireKey(b))
        assertNotEquals(key, ordinaryDnsWireKey(DnsMessage.buildQuery("example.org", 28)))
        assertNull(ordinaryDnsWireKey(a.copyOf().apply { this[3] = 0x10 }))
        assertNull(ordinaryDnsWireKey(a.copyOf().apply { this[11] = 1 }))
    }

    @Test fun repeatedQueriesShareOneLeaderAndKeepEveryFollower() {
        val pending = DnsInflight<Int>()
        val first = requireNotNull(pending.join("a", 0))
        repeat(30) { assertNull(pending.join("a", it + 1)) }
        val different = requireNotNull(pending.join("b", 31))
        assertEquals((1..30).toList(), pending.complete(first))
        assertTrue(pending.complete(different).isEmpty())
        val next = requireNotNull(pending.join("a", 32))
        assertTrue(pending.complete(next).isEmpty())
    }

    @Test fun groupsAndFollowerMemoryRemainBounded() {
        val pending = DnsInflight<Int>(maxGroups = 1, maxFollowers = 2, maxPerGroup = 2)
        val a = requireNotNull(pending.join("a", 1))
        assertNull(pending.join("a", 2))
        assertNull(pending.join("a", 3))
        assertNull(requireNotNull(pending.join("a", 4)).key)
        assertNull(requireNotNull(pending.join("b", 5)).key)
        assertEquals(listOf(2, 3), pending.complete(a))
        val old = requireNotNull(pending.join("a", 6))
        pending.clear()
        val new = requireNotNull(pending.join("a", 7))
        assertNull(pending.join("a", 8))
        assertTrue(pending.complete(old).isEmpty())
        assertEquals(listOf(8), pending.complete(new))
    }

    @Test fun measuredUniqueBurstIsAdmittedAndStillBounded() {
        val executor = createDnsExecutor(false)
        val hold = CountDownLatch(1)
        try {
            repeat(200) { executor.execute { hold.await() } }
            assertEquals(24, executor.corePoolSize)
            assertEquals(24, executor.queue.remainingCapacity())
            repeat(24) { executor.execute { hold.await() } }
            assertEquals(0, executor.queue.remainingCapacity())
            org.junit.Assert.assertThrows(java.util.concurrent.RejectedExecutionException::class.java) {
                executor.execute { hold.await() }
            }
        } finally {
            hold.countDown()
            executor.shutdown()
        }
    }
}
