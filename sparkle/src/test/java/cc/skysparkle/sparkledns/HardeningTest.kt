package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import okio.Buffer

class HardeningTest {
    @Test fun dnssecAndExtendedQuestionsNeverSharePlainCache() {
        val plain = DnsMessage.buildQuery("cache.example")
        val response = dnsResponse(plain, ttls = listOf(120))
        val variants = listOf(
            plain.copyOf().apply { this[3] = 16 },
            plain.copyOf().apply { this[3] = 32 },
            plain.copyOf().apply { this[11] = 1 } + byteArrayOf(0,0,41,4,-48,0,0,-128,0,0,0)
        )
        for (special in variants) {
            val cache = DnsCache(clock = { 0L })
            cache.put(special, response)
            assertNull(cache.get(plain))
            cache.put(plain, response)
            assertNull(cache.get(special))
            assertNotNull(cache.get(plain))
        }
    }

    @Test fun localAndCustomListsRespectScopedExceptionsAndSkipModifiers() {
        val rules = "||example.org^\n@@||ok.example.org^\n||bad.example.net^\n" +
            "||other.example^\$third-party\n||z.example^\$domain=example.org\n0.0.0.0 tracker.test"
        for (source in listOf("local:1", "https://example.net/list")) {
            val hits = mutableListOf<String>()
            BlocklistParser.readDomains(source, Buffer().writeUtf8(rules)) { hits += it }
            assertEquals(listOf("bad.example.net", "tracker.test"), hits)
        }
    }

    @Test fun rejectUnexpectedDropsBeforePublishing() {
        assertTrue(acceptableListSize(0, 1))
        assertTrue(acceptableListSize(100, 75))
        assertFalse(acceptableListSize(100, 74))
        assertFalse(acceptableListSize(200000, 1))
        assertFalse(acceptableListSize(0, 0))
    }

    @Test fun unchangedVpnHandleDoesNotOverrideTransportPolicy() {
        assertTrue(permitsTransfer(true, true, true, false, true))
        assertFalse(permitsTransfer(true, false, false, true, true))
        assertFalse(permitsTransfer(true, false, true, true, true))
        assertFalse(permitsTransfer(false, true, true, false, false))
        assertTrue(permitsTransfer(false, false, false, true, false))
    }
}
