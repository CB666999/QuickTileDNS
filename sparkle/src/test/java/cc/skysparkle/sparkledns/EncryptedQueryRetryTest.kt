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

    @Test fun resetOnAuthenticatedStreamGetsOneFreshAttemptWithRemainingBudget() {
        val wrapped = SSLException("closed").apply { initCause(java.net.SocketException("reset")) }
        val query = DnsMessage.buildQuery("example.org")
        var now = 0L
        var calls = 0
        val transport = object : Transport {
            override val lastProtocol = "DoT"
            override fun query(message: ByteArray): ByteArray = error("Unbounded query")
            override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
                check(++calls == 1)
                now += 350
                throw dotStreamFailure(wrapped, true, "RESPONSE")
            }
            override fun retryQuery(message: ByteArray, timeoutMs: Long): ByteArray {
                check(++calls == 2)
                assertEquals(4150L, timeoutMs)
                return requireNotNull(DnsMessage.errorReply(message, 3))
            }
            override fun shutdown() = Unit
        }
        assertEquals(3, DnsMessage.rcode(queryDohWithBudget(transport, query, 4500L, { now }, { false })))
        assertEquals(2, calls)
        assertEquals("SOCKET_IO", dotFailureCategory(dotStreamFailure(wrapped, false, "RESPONSE")))
        assertSame(wrapped, dotStreamFailure(wrapped, true, "TLS_HANDSHAKE"))
        val handshake = javax.net.ssl.SSLHandshakeException("bad certificate").apply {
            initCause(java.net.SocketException("closed"))
        }
        assertSame(handshake, dotStreamFailure(handshake, true, "RESPONSE"))
    }

    @Test fun dotPreservesValidatedServfailAndNeverRetriesDnsResponses() {
        val query = DnsMessage.buildQuery("example.org")
        for (rcode in listOf(2, 3, 5, 0)) {
            var calls = 0
            var clock = 0L
            val transport = object : Transport {
                override val lastProtocol = "DoT"
                override fun query(message: ByteArray): ByteArray = error("Unbounded attempt")
                override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
                    calls++
                    clock += 50
                    return requireNotNull(DnsMessage.errorReply(message, rcode))
                }
                override fun retryQuery(message: ByteArray, timeoutMs: Long): ByteArray =
                    error("A DNS reply must not trigger transport retry")
                override fun prepareRetry() = error("A DNS reply must not invalidate connections")
                override fun shutdown() = Unit
            }
            val result = queryDohWithBudget(transport, query, 4500, { clock }) { false }
            assertEquals(1, calls)
            assertEquals(rcode, DnsMessage.rcode(result))
        }
    }

    @Test fun twoBurstsOfServfailDoNotTriggerASecondLookupForEveryQuestion() {
        var calls = 0
        val transport = object : Transport {
            override val lastProtocol = "DoT"
            override fun query(message: ByteArray): ByteArray = error("Unbounded attempt")
            override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
                calls++
                val question = requireNotNull(DnsMessage.question(message))
                return requireNotNull(DnsMessage.errorReply(message,
                    if (question.name.endsWith(".example.invalid")) 2 else 0))
            }
            override fun prepareRetry() = error("Unexpected reconnect")
            override fun shutdown() = Unit
        }
        repeat(251) { i ->
            val failure = queryDohWithBudget(transport, DnsMessage.buildQuery("test-$i.example.invalid"),
                4500, { 0L }) { false }
            assertEquals(2, DnsMessage.rcode(failure))
            if (i % 5 == 0) {
                val healthy = queryDohWithBudget(transport, DnsMessage.buildQuery("example.org"),
                    4500, { 0L }) { false }
                assertEquals(0, DnsMessage.rcode(healthy))
            }
        }
        assertEquals(302, calls)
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
    @Test fun staleConcurrentFailureCannotRetireReplacementPool() {
        class Pool
        val evicted = mutableListOf<Pool>()
        val generations = ConnectionGenerations({ Pool() }, { pool -> evicted.add(pool); Unit })
        val first = generations.acquire()
        generations.rotateIfCurrent(first)
        val fresh = generations.acquire()
        repeat(15) { generations.rotateIfCurrent(first) }
        assertSame(fresh, generations.acquire())
        assertEquals(listOf(first), evicted)
        generations.rotateIfCurrent(fresh)
        assertNotSame(fresh, generations.acquire())
        assertEquals(listOf(first, fresh), evicted)
    }

    @Test fun rotatedGenerationIsNeverReacquiredEvenWhileOldCallIsRunning() {
        class Pool
        val evicted = mutableListOf<Pool>()
        val generations = ConnectionGenerations({ Pool() }, { pool -> evicted.add(pool); Unit })
        val running = generations.acquire()
        assertSame(running, generations.acquire())
        generations.rotate()
        val replacement = generations.acquire()
        assertNotSame(running, replacement)
        assertEquals(listOf(running), evicted)
        generations.finished(running)
        assertEquals(listOf(running, running), evicted)
        generations.finished(replacement)
        assertEquals(2, evicted.size)
        generations.close()
        assertSame(replacement, evicted.last())
        generations.rotate()
        try {
            generations.acquire()
            fail("Closed pool must not reopen")
        } catch (_: IOException) { }
    }
}
