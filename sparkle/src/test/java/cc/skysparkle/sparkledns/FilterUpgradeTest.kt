package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class FilterUpgradeTest {
    @Test fun oldIntervalsRetainTheirStoredOrdinals() {
        assertEquals(listOf(0L, 24L, 168L, 6L, 12L), UpdateInterval.entries.map { it.hours })
    }

    @Test fun presetsAreDistinctHttpsAndNoCredentialsAreDisplayed() {
        val urls = FilterFiles.presets.values
        assertEquals(urls.size, urls.distinct().size)
        assertTrue(urls.all { FilterFiles.valid(it) })
        assertEquals(listOf("HaGeZi PRO++", "HaGeZi Ultimate", "HaGeZi TIF FULL", "HaGeZi DynDNS",
            "HaGeZi Badware Hoster", "HaGeZi Spam TLDs", "HaGeZi DoH/VPN/TOR/Proxy Bypass", "OISD Big", "StevenBlack", "AdGuard DNS"),
            FilterFiles.presets.keys.toList())
        assertEquals(6, urls.count { it.endsWith("-onlydomains.txt") })
        assertTrue(FilterFiles.BYPASS.endsWith("/wildcard/doh-vpn-proxy-bypass-onlydomains.txt"))
        assertTrue(FilterFiles.BYPASS_DEFAULT_EXCEPTIONS.all { BlocklistParser.normalize(it) == it })
        assertTrue(FilterFiles.presets.getValue("HaGeZi PRO++").endsWith("/pro.plus-onlydomains.txt"))
        assertTrue(FilterFiles.presets.getValue("HaGeZi TIF FULL").endsWith("/tif-onlydomains.txt"))
        assertFalse(FilterFiles.valid("http://example.org/list"))
        assertFalse(FilterFiles.valid("https://user:pw@example.org/list"))
        assertEquals("example.org", FilterFiles.name("https://example.org/path?key=secret"))
    }

    private fun parse(name: String, data: String): List<String> = buildList {
        BlocklistParser.readDomains(FilterFiles.presets.getValue(name), okio.Buffer().writeUtf8(data)) { add(it) }
    }

    @Test fun onlySpamPresetCanBlockWholeTlds() {
        val rules = "||actor^\n||co.com^\n||com^\$important\n@@||org^\nnet"
        assertNull(BlocklistParser.parseLine("||actor^"))
        assertEquals(listOf("actor", "co.com"), parse("HaGeZi Spam TLDs", rules))
        val table = java.nio.LongBuffer.wrap(longArrayOf(DomainHash.of("actor")))
        assertTrue(isBlockedIn("foo.example.actor", table, longArrayOf()))
        assertFalse(isBlockedIn("foo.exampleactor", table, longArrayOf()))
    }

    @Test fun adGuardExceptionsStayLocalAndBrowserRulesAreSkipped() {
        val data = "||example.org^\n||safe.example.org^\n||ads.safe.example.org^\n" +
            "||bad.example.org^\n||other.net/ads^\n||another.net^\$third-party\n@@||safe.example.org^"
        assertEquals(listOf("bad.example.org"), parse("AdGuard DNS", data))
        assertEquals(listOf("example.org"), parse("OISD Big", "# Title\nexample.org"))
        assertEquals(listOf("safe.example.org"), parse("StevenBlack", "0.0.0.0 safe.example.org"))
    }

    @Test fun failuresSurviveExistingFileFormat() {
        val counters = HourlyCounters()
        QueryStatus.entries.forEach { counters.record(it, 10, null, 2L) }
        val restored = requireNotNull(HourlyCounters.decode(counters.encode()))
        assertEquals(1L, restored.summary(24, 2).failed)
        assertEquals(4L, restored.summary(24, 2).total)
    }

    @Test fun disablingLogErasesCachedSnapshotAndStopsRecording() {
        QueryLog.enableRecording(false)
        val q = DnsMessage.Question("example.org", 1)
        QueryLog.record(q, QueryStatus.BLOCKED, 0, -1)
        assertTrue(QueryLog.snapshot().isEmpty())
        QueryLog.enableRecording(true)
        QueryLog.record(q, QueryStatus.BLOCKED, 0, -1)
        assertEquals("example.org", QueryLog.snapshot().single().domain)
        QueryLog.enableRecording(false)
        assertTrue(QueryLog.snapshot().isEmpty())
        QueryLog.record(q, QueryStatus.OK, 3, -1)
        assertTrue(QueryLog.snapshot().isEmpty())
    }
}
