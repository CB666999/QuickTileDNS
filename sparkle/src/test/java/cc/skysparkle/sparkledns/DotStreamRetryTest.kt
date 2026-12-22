package cc.skysparkle.sparkledns

import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import org.junit.Assert.*
import org.junit.Test

class DotStreamRetryTest {
    /** Fails with the listed errors in order, then answers. */
    private class Failing(private val errors: List<IOException>) : Transport {
        var calls = 0
        override val lastProtocol = "DoT"
        override fun query(message: ByteArray): ByteArray = error("Unbounded query")
        override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
            errors.getOrNull(calls++)?.let { throw it }
            return message
        }
        override fun shutdown() = Unit
    }

    private val query = byteArrayOf(1, 2, 3)
    private fun run(transport: Transport) = queryDohWithBudget(transport, query, 4500, { 0L }) { false }

    @Test fun shortBurstOfClosedStreamsIsSurvived() {
        val transport = Failing(List(3) { EOFException() })
        assertArrayEquals(query, run(transport))
        assertEquals(4, transport.calls)
    }

    @Test fun repeatedStreamLossStaysBounded() {
        val transport = Failing(List(20) { EOFException() })
        assertThrows(EOFException::class.java) { run(transport) }
        assertEquals(6, transport.calls)
    }

    @Test fun timeoutsAndConnectErrorsAreNotRepeatedAgain() {
        for (second in listOf(SocketTimeoutException(), ConnectException())) {
            val transport = Failing(listOf(EOFException(), second, EOFException()))
            assertThrows(IOException::class.java) { run(transport) }
            assertEquals(2, transport.calls)
        }
    }
}
