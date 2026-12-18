package com.rbn.qtsettings.feature.dns

import cc.skysparkle.sparkledns.QueryEntry
import cc.skysparkle.sparkledns.QueryStatus
import com.rbn.qtsettings.feature.dns.presentation.groupQueryEntries
import org.junit.Assert.*
import org.junit.Test

class QueryHistoryGroupingTest {
    private fun query(id: Long, type: Int = 1, time: Long = 1200, domain: String = "probe.example",
        status: QueryStatus = QueryStatus.BLOCKED, uid: Int = 42, sources: List<String> = listOf("A", "B"),
        resolver: String = "NextDNS", protocol: String = "DoH", rcode: Int = 3) =
        QueryEntry(id, time, domain, type, status, 0, uid, sources, rcode, resolver, protocol)

    @Test fun matchingAAndHttpsCombineEvenWhenInterleavedAndKeepAllQueries() {
        val https = query(4, 65, 1550, sources = listOf("B", "A"))
        val other = query(3, domain = "other.example")
        val a = query(2, 1, 1200)
        val repeatedA = query(1, 1, 1100, rcode = 0)
        val groups = groupQueryEntries(listOf(https, other, a, repeatedA))
        assertEquals(2, groups.size)
        assertEquals(listOf(1, 65), groups[0].types)
        assertEquals(listOf(https, a, repeatedA), groups[0].entries)
        assertEquals(listOf(other), groups[1].entries)
        assertEquals(4, groups.sumOf { it.entries.size })
    }

    @Test fun distinctSecondsStatusSourcesApplicationsAndProtocolsRemainSeparate() {
        val base = query(9)
        val entries = listOf(base, query(8, time = 999), query(7, status = QueryStatus.OK),
            query(6, uid = 43), query(5, sources = listOf("A")), query(4, resolver = "Quad9"),
            query(3, protocol = "DoT"), query(2, domain = "other.example"))
        assertEquals(entries.size, groupQueryEntries(entries).size)
    }

    @Test fun olderRetainedBlocksNeverCombineWithRecentRequests() {
        val groups = groupQueryEntries(listOf(query(2, 65), query(1)), oldestRecentId = 2)
        assertEquals(2, groups.size)
        assertFalse(groups[0].older)
        assertTrue(groups[1].older)
    }
}
