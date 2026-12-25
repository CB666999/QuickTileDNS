package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class ServerFailureRegressionTest {
    @Test fun identicalFailureUsesOwnIdAndExpiresWithoutExtendingLifetime() {
        var now = 100L
        val cache = DnsServerFailureCache({ now })
        val query = DnsMessage.buildQuery("a.example.org")
        val response = requireNotNull(DnsMessage.servfail(query))
        cache.put(query, response)
        val retransmission = query.copyOf().apply { put16(this, 0, 0x1234) }
        val cached = requireNotNull(cache.get(retransmission))
        assertEquals(0x1234, u16(cached, 0))
        assertEquals(2, DnsMessage.rcode(cached))
        assertNull(cache.get(DnsMessage.buildQuery("a.example.org", 28)))
        assertNull(cache.get(DnsMessage.buildQuery("b.example.org")))
        now = 2099L
        assertNotNull(cache.get(query))
        now = 2100L
        assertNull(cache.get(query))
    }

    @Test fun onlyOrdinaryCompleteFailuresAreCachedAndRecoveryClearsThem() {
        val cache = DnsServerFailureCache({ 0L }, maxEntries = 1)
        val query = DnsMessage.buildQuery("a.example.org")
        val success = requireNotNull(DnsMessage.errorReply(query, 0))
        cache.put(query, success)
        assertNull(cache.get(query))
        val truncated = requireNotNull(DnsMessage.servfail(query)).apply { this[2] = (this[2].toInt() or 2).toByte() }
        cache.put(query, truncated)
        assertNull(cache.get(query))
        val cd = query.copyOf().apply { this[3] = 0x10 }
        cache.put(cd, requireNotNull(DnsMessage.servfail(cd)))
        assertNull(cache.get(cd))
        cache.put(query, requireNotNull(DnsMessage.servfail(query)))
        assertNotNull(cache.get(query))
        cache.remove(query)
        assertNull(cache.get(query))
        cache.put(query, requireNotNull(DnsMessage.servfail(query)))
        val second = DnsMessage.buildQuery("b.example.org")
        cache.put(second, requireNotNull(DnsMessage.servfail(second)))
        assertNull(cache.get(query))
        assertNotNull(cache.get(second))
        cache.clear()
        assertNull(cache.get(second))
    }

    @Test fun burstSchedulesOnlyOneIndependentProbePerInterval() {
        val limiter = ServerFailureProbeLimiter()
        assertTrue(limiter.acquire(0L))
        repeat(251) { assertFalse(limiter.acquire(30L + it)) }
        assertFalse(limiter.acquire(9999L))
        assertTrue(limiter.acquire(10000L))
        assertFalse(limiter.acquire(10001L))
        assertTrue(limiter.acquire(20000L))
    }

    @Test fun onlyFixedNamesAndTypesReachDiagnosticFailureSummary() {
        assertEquals("LEAK_TEST", diagnosisFailureGroup("random.dnsleaktest.org"))
        assertEquals("LEAK_TEST", diagnosisFailureGroup("random.dnsleaktest.com"))
        assertEquals("OTHER", diagnosisFailureGroup("dnsleaktest.org.example.com"))
        assertEquals("OTHER", diagnosisFailureGroup("private-unique-name.example.org"))
        assertEquals("CHATGPT", diagnosisFailureGroup("chatgpt.com"))
        assertEquals("NEXTDNS", diagnosisFailureGroup("private-profile.dns.nextdns.io"))
        assertEquals("HTTPS", diagnosisFailureType(65))
        assertEquals("DNSKEY", diagnosisFailureType(48))
        assertEquals("OTHER", diagnosisFailureType(65000))
    }
}
