package com.rbn.qtsettings.feature.dns

import cc.skysparkle.sparkledns.*
import com.rbn.qtsettings.feature.dns.presentation.description
import com.rbn.qtsettings.feature.dns.presentation.matchesFilter
import com.rbn.qtsettings.feature.dns.presentation.blockingLists
import com.rbn.qtsettings.feature.dns.presentation.ruleLabel
import com.rbn.qtsettings.feature.dns.presentation.searchDomain
import org.junit.Assert.*
import org.junit.Test

class DiagnosticsTest {
    @Test fun onlyPlainDomainSearchesTriggerLocalRulePreview() {
        assertEquals("accounts.doubleclick.net", searchDomain(" Accounts.DoubleClick.NET. "))
        listOf("", "AAAA", "AdGuard DNS", "https://example.org/a", "127.0.0.1", "||example.org^", "a..b")
            .forEach { assertNull(searchDomain(it)) }
    }

    @Test fun localRuleLabelsDistinguishMembershipAndEffectiveExceptions() {
        val d = FilterDecision("example.org", listOf("A"), null, true, true)
        assertEquals("Auf einer Sperrliste", d.ruleLabel())
        assertEquals("Auf 2 Sperrlisten", d.copy(matches = listOf("A", "B")).ruleLabel())
        assertEquals("Auf keiner aktiven Sperrliste", d.copy(matches = emptyList()).ruleLabel())
        assertEquals("Lokal erlaubt · Domain-Ausnahme", d.copy(exception = "Domain-Ausnahme").ruleLabel())
        assertEquals("Lokale Filter ausgeschaltet", d.copy(enabled = false).ruleLabel())
        assertEquals("Sperrlisten nicht verfügbar", d.copy(available = false).ruleLabel())
    }

    @Test fun pickerOnlyContainsSourcesFromMatchingHistory() {
        val entries = listOf("first", "second").mapIndexed { i, name ->
            QueryEntry(i.toLong(), 0, "$name.example", 1, QueryStatus.BLOCKED, 0, -1, listOf(name))
        }
        fun sources(term: String) = entries.filter { it.matchesFilter(term, QueryStatus.BLOCKED) }.blockingLists()
        assertTrue(sources("absent.example").isEmpty())
        assertEquals(listOf("first"), sources("FIRST.example"))
        assertEquals(2, sources("A").size)
    }

    @Test fun historyDistinguishesLocalRulesFromServerResponses() {
        val blocked = QueryEntry(1, 0, "www.awin.com", 65, QueryStatus.BLOCKED, 0, -1,
            listOf("A", "B"), 3)
        assertTrue(blocked.matchesFilter("HTTPS", null))
        assertTrue(blocked.matchesFilter("AWIN", QueryStatus.BLOCKED))
        assertTrue(blocked.matchesFilter("b", null))
        assertFalse(blocked.matchesFilter("awin", QueryStatus.CACHED))
        assertEquals("Blockiert durch A, B", blocked.description())
        val remote = QueryEntry(2, 0, "www.awin.com", 1, QueryStatus.OK, 42, -1, rcode = 3)
        assertFalse(remote.description().contains("Blockiert"))
        assertTrue(remote.description().contains("NextDNS"))
    }

    @Test fun exceptionsAndUnavailableDataTakePrecedence() {
        val d = FilterDecision("example.org", listOf("Eigene Sperrliste"), null, true, true)
        assertTrue(d.blocked)
        assertFalse(d.copy(enabled = false).blocked)
        assertFalse(d.copy(available = false).blocked)
        val allowed = d.copy(exception = "Domain-Ausnahme")
        assertFalse(allowed.blocked)
        assertEquals("Domain-Ausnahme", allowed.exception)
        assertFalse(d.copy(matches = emptyList()).blocked)
    }
}
