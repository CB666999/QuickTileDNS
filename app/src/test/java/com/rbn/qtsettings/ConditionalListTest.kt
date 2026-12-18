package com.rbn.qtsettings

import android.net.Uri
import cc.skysparkle.sparkledns.*
import java.io.File
import org.junit.After
import org.junit.Before
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ConditionalListTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private fun add(name: String, rules: String): String {
        val file = File.createTempFile("rules", ".txt", app.cacheDir)
        try {
            file.writeText(rules)
            return Blocklist.importFile(app, Uri.fromFile(file), name).url
        } finally { file.delete() }
    }

    @Before @After fun reset() {
        QueryLog.enableRecording(false)
        Blocklist.ensureLoaded(app)
        Blocklist.lists.value.forEach { Blocklist.removeList(app, it.url) }
        Blocklist.removeAllowed(app, "test.example")
        Blocklist.setEnabled(app, true)
    }

    private fun blocked(name: String, type: Int) = Blocklist.blockLocally(DnsMessage.Question(name, type), -1)

    @Test fun scopedRulesSurviveRemappingAndLogOnlyTheActualSource() {
        val url = add("IPv6", "||test.example^\$dnstype=AAAA|HTTPS")
        add("IPv4", "||test.example^\$dnstype=A")
        Blocklist.setListEnabled(app, url, false)
        assertFalse(blocked("test.example", 28))
        Blocklist.setListEnabled(app, url, true)
        for (capture in listOf(false, true)) {
            QueryLog.enableRecording(capture)
            for (type in listOf(1, 28, 64, 65, 16)) {
                val block = type in listOf(1, 28, 65)
                assertEquals(block, blocked("child.test.example", type))
                assertEquals(block, Blocklist.inspect("child.test.example", type).blocked)
                if (capture && block) {
                    val hit = QueryLog.snapshot().first()
                    assertEquals(0, hit.rcode)
                    assertEquals(listOf(if (type == 1) "IPv4" else "IPv6"), hit.sources)
                }
            }
        }
        assertTrue(FilterMemory.indexBytes.value > 0L)
        assertFalse(requireNotNull(FilterMemory.updates.value).running)
        assertFalse(requireNotNull(FilterMemory.indexing.value).running)
    }

    @Test fun perListExceptionDoesNotFreeSiblingsOrOverrideAnotherList() {
        add("Familie", "||test.example^\n@@||ok.test.example^\$dnstype=A")
        assertFalse(blocked("ok.test.example", 1))
        assertTrue(blocked("ok.test.example", 28))
        assertTrue(blocked("other.test.example", 1))
        add("Weitere", "ok.test.example")
        QueryLog.enableRecording(true)
        assertTrue(blocked("ok.test.example", 1))
        assertEquals(listOf("Weitere"), QueryLog.snapshot().first().sources)
        assertTrue(blocked("ok.test.example", 28))
        assertEquals(2, QueryLog.snapshot().first().sources.size)
    }

    @Test fun negativeTypesPriorityAndUserException() {
        add("DNS", "||test.example^\$dnstype=~AAAA|~TXT\n@@||ok.test.example^\n" +
            "||ok.test.example^\$important,dnstype=HTTPS|A\n@@||ok.test.example^\$dnstype=A,important")
        assertFalse(blocked("test.example", 28))
        assertFalse(blocked("test.example", 16))
        assertTrue(blocked("test.example", 65000))
        assertTrue(blocked("ok.test.example", 65))
        assertFalse(blocked("ok.test.example", 1))
        assertFalse(blocked("ok.test.example", 64))
        assertTrue(Blocklist.addAllowed(app, "test.example"))
        assertFalse(blocked("ok.test.example", 65))
    }

    @Test fun browserModifiersAndInvalidTypeCombinationsAreNeverExpanded() {
        add("Mixed", "plain.example\n||a.example^\$dnstype=A,third-party\n||b.example^\$dnstype=BAD\n" +
            "||c.example^\$dnstype=A|~TXT\n||d.example^\$domain=page.example\n||e.example^\$script,important")
        assertTrue(blocked("plain.example", 1))
        for (c in 'a'..'e') assertFalse(blocked("$c.example", 1))
    }

    @Test fun plainAndConditionalRulesOnSameNameAreOrderIndependent() {
        add("All", "||test.example^\$dnstype=AAAA\ntest.example\n@@||test.example^\$dnstype=TXT")
        assertTrue(blocked("test.example", 1))
        assertTrue(blocked("test.example", 28))
        assertFalse(blocked("test.example", 16))
    }

    @Test fun domainEditorNeverStripsAnAdblockCondition() {
        val conditional = "||test.example^\$dnstype=AAAA,important\n||test.example/ads\n@@||test.example^"
        assertEquals(0, Blocklist.importDomains(app, conditional, false))
        assertFalse(blocked("test.example", 1))
    }

    @Test fun simpleExceptionKeepsSiblingBlockingAcrossReload() {
        val url = add("Parent", "||test.example^\n@@||ok.test.example^")
        Blocklist.setListEnabled(app, url, false)
        Blocklist.setListEnabled(app, url, true)
        assertFalse(blocked("ok.test.example", 1))
        assertTrue(blocked("other.test.example", 1))
    }
}
