package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class MemoryBudgetTest {
    @Test fun heapSamplesResetPerOperationAndDoNotTrackIdleChanges() {
        var used = 40L
        val meter = HeapMeter { used }
        meter.begin()
        used = 90
        meter.sample()
        used = 55
        meter.sample(finish = true)
        used = 140
        meter.sample()
        assertEquals(MemorySample(40, 90, 55, false), meter.samples.value)
        meter.begin()
        assertEquals(MemorySample(140, 140, 140, true), meter.samples.value)
    }

    @Test fun replacementAndExpiryReleaseTheirBudget() {
        var now = 0L
        val c = DnsCache(clock = { now })
        val q = DnsMessage.buildQuery("cache.example")
        val response = dnsResponse(q, ttls = listOf(1))
        c.put(q, response)
        val original = c.usage()
        assertTrue(original.bytes > response.size)
        c.put(q, response)
        assertEquals(original, c.usage())
        now = 1500
        assertNull(c.get(q))
        // Within the RFC 8767 stale window the entry still holds its budget.
        assertEquals(original.bytes, c.usage().bytes)
        now = 1000 + 6L * 60 * 60 * 1000
        assertNull(c.get(q))
        assertEquals(0L, c.usage().bytes)
        assertEquals(original.bytes, c.usage().peak)
    }

    @Test fun byteBudgetEvictsLeastRecentlyUsedBeforeEntryLimit() {
        val qs = List(3) { DnsMessage.buildQuery("cache$it.example") }
        val single = DnsCache(clock = { 0L })
        single.put(qs[0], dnsResponse(qs[0], ttls = listOf(10)))
        val cost = single.usage().bytes
        val c = DnsCache(maxBytes = cost * 2, clock = { 0L })
        for (i in 0..1) c.put(qs[i], dnsResponse(qs[i], ttls = listOf(10)))
        assertNotNull(c.get(qs[0]))
        c.put(qs[2], dnsResponse(qs[2], ttls = listOf(10)))
        assertNull(c.get(qs[1]))
        assertEquals(CacheUsage(2, 2 * cost, 2 * cost, 2 * cost, 1), c.usage())
        val tiny = DnsCache(maxBytes = 1, clock = { 0L })
        tiny.put(qs[2], dnsResponse(qs[2], ttls = listOf(10)))
        assertEquals(0, tiny.usage().entries)
    }
}
