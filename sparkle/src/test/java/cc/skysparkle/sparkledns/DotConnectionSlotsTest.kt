package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class DotConnectionSlotsTest {
    @Test fun sequentialTrafficReusesWarmLaneWithoutOpeningAllConnections() {
        val slots = DotConnectionSlots(listOf(1, 2, 3))
        repeat(30) { assertEquals(1, slots.withSlot(1000) { it }) }
        slots.withSlot(1000) { first ->
            assertEquals(1, first)
            assertEquals(2, slots.withSlot(1000) { it })
        }
    }

    @Test fun stalledLaneDoesNotHoldOtherLanes() {
        val slots = DotConnectionSlots(listOf(1, 2))
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val executor = Executors.newSingleThreadExecutor()
        try {
            val first = executor.submit<Int> {
                slots.withSlot(1000) { lane ->
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    lane
                }
            }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertEquals(2, slots.withSlot(1000) { it })
            assertFalse(first.isDone)
            release.countDown()
            assertEquals(1, first.get(5, TimeUnit.SECONDS))
        } finally {
            release.countDown()
            executor.shutdownNow()
        }
    }

    @Test fun waitingForBusyLaneIsBoundedAndExceptionsReturnLease() {
        val slots = DotConnectionSlots(listOf(1))
        slots.withSlot(1000) {
            assertThrows(SocketTimeoutException::class.java) {
                slots.withSlot(10) { fail("Unexpected second owner") }
            }
        }
        assertThrows(IOException::class.java) {
            slots.withSlot(1000) { throw IOException("broken TLS lane") }
        }
        assertEquals(1, slots.withSlot(1000) { it })
        assertThrows(SocketTimeoutException::class.java) { slots.withSlot(0) { it } }
    }
}
