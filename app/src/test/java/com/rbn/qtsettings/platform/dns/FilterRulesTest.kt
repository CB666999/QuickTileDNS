package com.rbn.qtsettings.platform.dns

import cc.skysparkle.sparkledns.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowSystemClock
import java.time.Duration

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FilterRulesTest {
    private val app get() = RuntimeEnvironment.getApplication()

    // Robolectric keeps the process-wide filter index between methods on this SDK.
    @org.junit.Before @org.junit.After
    fun clearRules() {
        Blocklist.ensureLoaded(app)
        Blocklist.lists.value.forEach { Blocklist.removeList(app, it.url) }
        Blocklist.custom.value.forEach { Blocklist.removeCustom(app, it) }
        Blocklist.allowed.value.forEach { Blocklist.removeAllowed(app, it) }
        Blocklist.remaining().keys.forEach(Blocklist::revokeTemporary)
    }

    @Test fun importAndTemporaryOverrideAreBounded() {
        assertEquals(2, Blocklist.importDomains(app, "alpha.org,alpha.org\nbeta.org;bad", false))
        assertTrue(Blocklist.isBlocked("one.alpha.org"))
        assertFalse(Blocklist.allowFor("alpha.org", 0))
        assertTrue(Blocklist.allowFor("alpha.org", 5))
        assertFalse(Blocklist.isBlocked("one.alpha.org"))
        assertTrue(Blocklist.isBlocked("beta.org"))
        ShadowSystemClock.advanceBy(Duration.ofMinutes(6))
        assertTrue(Blocklist.isBlocked("one.alpha.org"))
        assertTrue(Blocklist.remaining().isEmpty())
    }

    @Test fun importPreservesExistingRulesAndDoesNotTriggerNetwork() {
        Blocklist.addCustom(app, "existing.example")
        val backup = """{"format":1,"interval":"SIX","lists":[{"url":"https://example.org/list","name":"My list","enabled":true}],"allow":["ok.example"],"block":["ads.example"]}"""
        FilterFiles.restore(app, backup)
        assertTrue(Blocklist.isBlocked("existing.example"))
        assertTrue(Blocklist.isBlocked("ads.example"))
        assertTrue(Blocklist.allowed.value.contains("ok.example"))
        assertFalse(Blocklist.lists.value.single().enabled)
        assertNull(Blocklist.busy.value)
        assertEquals(UpdateInterval.SIX, Prefs(app).updateInterval)
        assertThrows(IllegalArgumentException::class.java) {
            FilterFiles.restore(app, backup.replace("https://", "http://"))
        }
        Blocklist.setListEnabled(app, "https://example.org/list", true)
        assertTrue(Blocklist.damaged.value)
        Blocklist.removeList(app, "https://example.org/list")
        assertFalse(Blocklist.damaged.value)
    }

    @Test fun legacyAndCurrentPhishingArmySubscriptionsMergeWithoutDownloads() {
        val old = "https://phishing.army/download/phishing_army_blocklist_extended.txt"
        val current = "https://phishing.army/download/phishing-army-domains.txt"
        val backup = """{"format":1,"interval":"DAILY","lists":[{"url":"$old","name":"Meine Liste","enabled":true},{"url":"$current","enabled":true}],"allow":[],"block":[]}"""
        FilterFiles.restore(app, backup)
        assertEquals(current, Blocklist.lists.value.single().url)
        assertEquals("Meine Liste", Blocklist.titles.value[current])
        assertTrue(Blocklist.lists.value.single().pending)
        assertEquals(0, Blocklist.addLists(app, listOf(old, current)))
        assertNull(Blocklist.busy.value)
    }

    @Test fun ownSubdomainsCompactOnImportAndEditWithoutTouchingExceptions() {
        Blocklist.importDomains(app, "deep.ads.example ads.example notads.example", false)
        assertEquals(listOf("ads.example", "notads.example"), Blocklist.custom.value)
        Blocklist.addAllowed(app, "ok.ads.example")
        Blocklist.addCustom(app, "more.ads.example")
        assertEquals(2, Blocklist.custom.value.size)
        assertFalse(Blocklist.isBlocked("ok.ads.example"))
        assertTrue(Blocklist.isBlocked("deep.ads.example"))
        Blocklist.removeCustom(app, "ads.example")
        assertFalse(Blocklist.isBlocked("deep.ads.example"))
        assertTrue(Blocklist.isBlocked("notads.example"))
    }

    @Test fun approvedImportQueuesOnlyEnabledListsAndKeepsDisabledBootChoice() {
        val backup = """{"format":1,"boot":false,"interval":"OFF","lists":[{"url":"https://example.org/a","enabled":true},{"url":"https://example.org/b","enabled":false}],"allow":[],"block":["a.ads.example","ads.example"]}"""
        FilterFiles.restore(app, backup, startApproved = true)
        val items = Blocklist.lists.value
        assertTrue(items.first().autoStart)
        assertFalse(items.last().autoStart)
        assertTrue(items.none { it.enabled })
        assertEquals(listOf("ads.example"), Blocklist.custom.value)
        assertFalse(Prefs(app).boot)
        Blocklist.setAutoStart(app, items.first().url, false)
        assertFalse(Blocklist.lists.value.first().scheduled)
    }
}
