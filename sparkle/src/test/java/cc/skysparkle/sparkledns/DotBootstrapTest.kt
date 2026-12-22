package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class DotBootstrapTest {
    private fun answer(query: ByteArray) = query.copyOf().apply {
        this[2] = 0x81.toByte()
        put16(this, 6, 1)
    } + byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192.toByte(), 0, 2, 1)

    @Test fun eightLanesShareOneCachedAuthenticatedBootstrapAndRespectTtl() {
        val calls = AtomicInteger()
        val now = AtomicLong(1000)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val workers = Executors.newFixedThreadPool(8)
        val bootstrap = DotBootstrap({ fail("Synthetic bootstrap must not use a socket"); false }, now::get) { query, _ ->
            assertEquals("resolver.example", DnsMessage.question(query)?.name)
            if (calls.incrementAndGet() == 1) {
                entered.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            answer(query)
        }
        try {
            val requests = List(8) { workers.submit<String> { bootstrap.resolve("resolver.example", 4500).single().hostAddress!! } }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            release.countDown()
            requests.forEach { assertEquals("192.0.2.1", it.get(5, TimeUnit.SECONDS)) }
            assertEquals(1, calls.get())
            now.addAndGet(31000)
            assertEquals("192.0.2.1", bootstrap.resolve("resolver.example", 4500).single().hostAddress)
            assertEquals(2, calls.get())
            bootstrap.networkLost()
            bootstrap.resolve("resolver.example", 4500)
            assertEquals("Valid authenticated address survives a bearer change", 2, calls.get())
            now.addAndGet(31000)
            bootstrap.resolve("resolver.example", 4500)
            assertEquals(3, calls.get())
        } finally {
            release.countDown()
            workers.shutdownNow()
            bootstrap.shutdown()
        }
    }

    @Test fun bootstrapBudgetAndEndpointLabelsRemainBounded() {
        assertEquals(1300L, bootstrapAttemptBudget(3200L))
        assertEquals(1300L, bootstrapAttemptBudget(1900L))
        assertEquals(600L, bootstrapAttemptBudget(600L))
        assertEquals(0L, bootstrapAttemptBudget(0L))
        assertEquals("QUAD9_1", bootstrapEndpoint(java.net.InetAddress.getByAddress(byteArrayOf(9, 9, 9, 9))))
        assertEquals("QUAD9_2", bootstrapEndpoint(java.net.InetAddress.getByAddress(byteArrayOf(149.toByte(), 112, 112, 112))))
        assertEquals("UNKNOWN", bootstrapEndpoint(java.net.InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, 1))))
        assertEquals("UNKNOWN", bootstrapEndpoint(null))
    }

    @Test fun transientBootstrapFailureRecoversAllConcurrentRequests() {
        val calls = AtomicInteger()
        val now = AtomicLong(1000)
        val workers = Executors.newFixedThreadPool(24)
        val start = CountDownLatch(1)
        val bootstrap = DotBootstrap({ false }, now::get) { query, budget ->
            assertTrue(budget in 1L..1300L)
            if (calls.incrementAndGet() <= 2) throw java.io.IOException("No route")
            answer(query)
        }
        try {
            val requests = List(164) {
                workers.submit<String> {
                    check(start.await(5, TimeUnit.SECONDS))
                    bootstrap.resolve("resolver.example", 4500).single().hostAddress!!
                }
            }
            start.countDown()
            requests.forEach { assertEquals("192.0.2.1", it.get(5, TimeUnit.SECONDS)) }
            assertEquals("Two failed attempts and one shared successful attempt", 3, calls.get())
        } finally {
            start.countDown()
            workers.shutdownNow()
            bootstrap.shutdown()
        }
    }

    @Test fun permanentOutageRemainsBoundedAndNextRequestCanRecover() {
        val calls = AtomicInteger()
        var available = false
        val bootstrap = DotBootstrap({ false }, { 1000 }) { query, _ ->
            calls.incrementAndGet()
            if (!available) throw java.io.IOException("No route")
            answer(query)
        }
        try {
            val started = System.nanoTime()
            assertThrows(SocketTimeoutException::class.java) {
                bootstrap.resolve("resolver.example", 500)
            }
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 1500)
            assertTrue(calls.get() in 2..6)
            available = true
            assertEquals("192.0.2.1", bootstrap.resolve("resolver.example", 4500).single().hostAddress)
        } finally { bootstrap.shutdown() }
    }

    @Test fun bearerChangeDuringBootstrapDiscardsOldResultAndRecovers() {
        val calls = AtomicInteger()
        lateinit var bootstrap: DotBootstrap
        bootstrap = DotBootstrap({ false }, { 1000 }) { query, _ ->
            if (calls.incrementAndGet() == 1) {
                bootstrap.networkLost()
                answer(query).apply { this[lastIndex] = 2 }
            } else answer(query)
        }
        try {
            assertEquals("192.0.2.1", bootstrap.resolve("resolver.example", 4500).single().hostAddress)
            assertEquals(2, calls.get())
            assertEquals("192.0.2.1", bootstrap.resolve("resolver.example", 4500).single().hostAddress)
            assertEquals(2, calls.get())
        } finally { bootstrap.shutdown() }
    }

    @Test fun certificateFailureIsNotRetriedOrDowngraded() {
        val calls = AtomicInteger()
        val bootstrap = DotBootstrap({ false }, { 1000 }) { _, _ ->
            calls.incrementAndGet()
            throw javax.net.ssl.SSLHandshakeException("Untrusted certificate")
        }
        try {
            assertThrows(javax.net.ssl.SSLHandshakeException::class.java) {
                bootstrap.resolve("resolver.example", 4500)
            }
            assertEquals(1, calls.get())
        } finally { bootstrap.shutdown() }
    }

    @Test fun literalQuad9BootstrapDoesNotPerformAnyDnsLookup() {
        val bootstrap = DotBootstrap({ false }, { 1000 }) { _, _ ->
            fail("Literal resolver must not recurse")
            byteArrayOf()
        }
        try {
            assertEquals(listOf("9.9.9.9", "149.112.112.112"),
                bootstrap.resolve("dns.quad9.net", 4500).map { it.hostAddress })
            assertThrows(java.io.IOException::class.java) { bootstrap.resolve("https://invalid.example", 4500) }
            assertThrows(java.io.IOException::class.java) { bootstrap.resolve("resolver.example", 0) }
        } finally { bootstrap.shutdown() }
    }

    @Test fun dotWorkersMatchTlsLanesAndBacklogRemainsBounded() {
        val pool = createDnsExecutor(false)
        try {
            assertEquals(DOT_CONNECTION_LANES, pool.corePoolSize)
            assertEquals(DOT_CONNECTION_LANES, pool.maximumPoolSize)
            assertEquals(DOT_QUEUE_CAPACITY, pool.queue.remainingCapacity())
            assertEquals(200, pool.queue.remainingCapacity())
        } finally { pool.shutdownNow() }
    }
}
