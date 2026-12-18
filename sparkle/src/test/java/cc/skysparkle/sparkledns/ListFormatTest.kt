package cc.skysparkle.sparkledns

import okio.Buffer
import org.junit.Assert.*
import org.junit.Test

class ListFormatTest {
    private fun read(text: String, url: String = "local:test") = buildList {
        BlocklistParser.readDomains(url, Buffer().writeUtf8(text)) { add(it) }
    }

    @Test fun hostsAliasesAreReadForLocalAndOnlineSources() {
        val text = "\uFEFF0.0.0.0 one.example TWO.example.\tthree.example # ignore.example\n" +
            "::1 localhost four.example\n192.0.2.4 mail.example"
        for (url in listOf("local:1", "https://example.org/list", FilterFiles.presets.getValue("StevenBlack"))) {
            assertEquals(listOf("one.example", "two.example", "three.example", "four.example"), read(text, url))
        }
    }

    @Test fun dnsmasqNeverTurnsForwardingIntoBlocking() {
        val text = "server=/ok.example/1.1.1.1\naddress=/mail.example/192.0.2.2\n" +
            "address=/one.example/two.example/#\naddress=/three.example/::\n" +
            "server=/four.example/\nlocal=/five.example/\nserver=/system.example/#"
        assertEquals(listOf("one.example", "two.example", "three.example", "four.example", "five.example"), read(text))
    }

    @Test fun onlyBlockingUnboundZonesAreImported() {
        val text = "local-zone: \"keep.example.\" transparent\nlocal-zone: \"a.example.\" always_nxdomain # note\n" +
            "local-zone: b.example always_null\nlocal-zone: \"legit.example\" redirect\nlocal-zone: c.example always_refuse"
        assertEquals(listOf("a.example", "b.example", "c.example"), read(text))
    }

    @Test fun browserConditionsStayScopedAndAliasesRespectAllowRules() {
        val text = "||a.example^\$important\n||b.example^\$third-party,important\n||c.example/ads\n" +
            "0.0.0.0 allow.example d.example\n@@||allow.example^\n||e.example^\$domain=example.org"
        assertEquals(listOf("a.example", "d.example"), read(text))
    }
}
