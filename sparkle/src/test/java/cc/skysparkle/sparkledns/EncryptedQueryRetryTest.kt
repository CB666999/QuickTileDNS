package cc.skysparkle.sparkledns

import java.io.IOException
import java.net.UnknownHostException
import javax.net.ssl.SSLException
import org.junit.Assert.*
import org.junit.Test

class EncryptedQueryRetryTest {
    private class Stub(private val firstError: IOException, private val afterReset: () -> Unit = {}) : Transport {
        var calls = 0
        var resets = 0
        override val lastProtocol: String? = null
        override fun query(message: ByteArray): ByteArray {
            if (++calls == 1) throw firstError
            return message
        }
        override fun prepareRetry() { resets++; afterReset() }
        override fun shutdown() = Unit
    }

    @Test fun transientFailureResetsConnectionAndRetriesSameTransport() {
        val transport = Stub(java.net.SocketTimeoutException())
        val query = byteArrayOf(1, 2, 3)
        assertArrayEquals(query, queryEncryptedWithRetry(transport, query) { false })
        assertEquals(2, transport.calls)
        assertEquals(1, transport.resets)
    }

    @Test fun tlsAndBootstrapErrorsNeverRetryOrDowngrade() {
        for (error in listOf(SSLException("test"), UnknownHostException("test"))) {
            val transport = Stub(error)
            try {
                queryEncryptedWithRetry(transport, byteArrayOf(1)) { false }
                fail("Expected the original security/lookup error")
            } catch (e: IOException) { assertSame(error, e) }
            assertEquals(1, transport.calls)
            assertEquals(0, transport.resets)
        }
    }

    @Test fun closedSessionCannotRetry() {
        var closed = false
        val transport = Stub(IOException("test")) { closed = true }
        try {
            queryEncryptedWithRetry(transport, byteArrayOf(1)) { closed }
            fail("Closed session must not retry")
        } catch (_: IOException) { }
        assertEquals(1, transport.calls)
        assertEquals(1, transport.resets)
    }
}
