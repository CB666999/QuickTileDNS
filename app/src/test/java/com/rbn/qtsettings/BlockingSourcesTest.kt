package com.rbn.qtsettings

import android.content.Context
import android.net.Uri
import cc.skysparkle.sparkledns.*
import com.rbn.qtsettings.feature.dns.presentation.blockingLists
import com.rbn.qtsettings.feature.dns.presentation.matchesFilter
import java.io.File
import java.security.MessageDigest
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
class BlockingSourcesTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private fun add(title: String, domains: String): String {
        val file = File.createTempFile("list", ".txt", app.cacheDir)
        try {
            file.writeText(domains)
            return Blocklist.importFile(app, Uri.fromFile(file), title).url
        } finally {
            file.delete()
        }
    }

    private fun block(domain: String, type: Int = 1) =
        Blocklist.blockLocally(DnsMessage.Question(domain, type), -1)

    // Robolectric can reuse Kotlin objects across fresh app data directories.
    @Before @After fun reset() {
        QueryLog.enableRecording(false)
        Blocklist.ensureLoaded(app)
        Blocklist.lists.value.forEach { Blocklist.removeList(app, it.url) }
        Blocklist.removeAllowed(app, "probe.example")
        Blocklist.removeCustom(app, "probe.example")
        Blocklist.setEnabled(app, true)
    }

    @Test fun previewDoesNotWriteHistoryAndReactsToExceptionsAndListChanges() {
        val url = add("Elternregel", "doubleclick.net")
        val name = "accounts.doubleclick.net"
        QueryLog.enableRecording(true)
        assertTrue(Blocklist.inspect(name).blocked)
        val before = Blocklist.ruleRevision.value
        Blocklist.allowFor("doubleclick.net", 5)
        assertTrue(Blocklist.ruleRevision.value > before)
        val temporary = Blocklist.inspect(name)
        assertNotNull(temporary.temporaryUntil)
        assertFalse(temporary.blocked)
        org.robolectric.shadows.ShadowSystemClock.advanceBy(java.time.Duration.ofMinutes(6))
        assertTrue(Blocklist.inspect(name).blocked)
        Blocklist.revokeTemporary("doubleclick.net")
        val previous = Blocklist.ruleRevision.value
        Blocklist.setListEnabled(app, url, false)
        assertTrue(Blocklist.ruleRevision.value > previous)
        assertTrue(Blocklist.inspect(name).matches.isEmpty())
        assertTrue(QueryLog.snapshot().isEmpty())
    }

    @Test fun overlappingRulesAreCapturedOncePerListAcrossTypesAndListChanges() {
        val first = add("Eins", "probe.example\nsub.probe.example")
        val second = add("Zwei", "sub.probe.example")
        Blocklist.addCustom(app, "probe.example")
        QueryLog.enableRecording(true)
        for (type in listOf(1, 28, 64, 65)) assertTrue(block("sub.probe.example", type))
        Blocklist.rename(app, first, "Neu")
        Blocklist.setListEnabled(app, second, false)
        assertTrue(block("sub.probe.example"))
        Blocklist.removeList(app, first)
        assertTrue(Blocklist.addAllowed(app, "probe.example"))
        assertFalse(block("sub.probe.example"))
        val entries = QueryLog.snapshot()
        assertEquals(5, entries.size)
        assertEquals(listOf("Eigene Sperrliste", "Neu"), entries.first().sources)
        for (entry in entries.drop(1)) {
            assertEquals(listOf("Eigene Sperrliste", "Eins", "Zwei"), entry.sources)
            assertEquals(QueryStatus.BLOCKED, entry.status)
        }
    }

    @Test fun wireNameIsNotReinterpretedAsUserInputWhenRecording() {
        add("Elternregel", "probe.example")
        QueryLog.enableRecording(true)
        assertTrue(block("-service.probe.example"))
        assertTrue(block("prefix:label.probe.example", 64))
        assertEquals(listOf("Elternregel"), QueryLog.snapshot().first().sources)
        assertEquals(listOf("Elternregel"), QueryLog.snapshot().last().sources)
        QueryLog.enableRecording(false)
        assertTrue(block("sub.probe.example"))
        assertTrue(QueryLog.snapshot().isEmpty())
    }

    @Test fun sameTitlesStayDistinctAndSelectableBeyondFirstPage() {
        add("Schutz", "probe.example")
        add("Schutz", "probe.example")
        add("Schutz plus", "other.example")
        QueryLog.enableRecording(true)
        assertTrue(block("probe.example"))
        repeat(30) { assertTrue(block("other.example")) }
        QueryLog.record(DnsMessage.Question("remote.example", 1), QueryStatus.OK, 1, -1, 3, "Quad9")
        val entries = QueryLog.snapshot()
        assertEquals(3, entries.blockingLists().size)
        assertEquals(listOf("Schutz · 1", "Schutz · 2"), entries.last().sources)
        for (name in entries.last().sources) {
            assertEquals("probe.example", entries.single { it.matchesFilter("", QueryStatus.BLOCKED, name) }.domain)
        }
        assertTrue(entries.first().sources.isEmpty())
    }

    @Test fun restoredBackupUsesItsOwnUnionAndAttribution() {
        val first = add("Aktuell", "primary.example")
        val other = add("Weitere", "other.example")
        fun key(url: String) = MessageDigest.getInstance("SHA-256").digest(url.toByteArray())
            .take(8).joinToString("") { "%02x".format(it) }
        val dir = File(app.filesDir, "blocklist")
        val primary = File(dir, "list_${key(first)}.bin")
        val original = File(dir, "original.bin")
        val prefs = app.getSharedPreferences("blocklist", Context.MODE_PRIVATE)
        val checksum = requireNotNull(prefs.getString("sum_${key(other)}", null))
        File(dir, "list_${key(other)}.bin").copyTo(File(primary.path + ".bak"))
        prefs.edit().putString("backup_${key(first)}", checksum).apply()
        assertTrue(primary.renameTo(original))
        Blocklist.setListEnabled(app, other, true)
        QueryLog.enableRecording(true)
        assertFalse(block("primary.example"))
        assertTrue(block("other.example"))
        assertEquals(listOf("Aktuell", "Weitere"), QueryLog.snapshot().single().sources)
        assertTrue(original.renameTo(primary))
        Blocklist.setListEnabled(app, other, true)
        assertTrue(block("primary.example"))
        assertEquals(listOf("Aktuell"), QueryLog.snapshot().first().sources)
    }
}
