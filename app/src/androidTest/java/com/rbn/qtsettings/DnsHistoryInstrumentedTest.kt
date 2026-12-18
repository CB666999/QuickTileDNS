package com.rbn.qtsettings

import android.net.Uri
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import cc.skysparkle.sparkledns.*
import com.rbn.qtsettings.core.designsystem.theme.QuickTileSettingsTheme
import com.rbn.qtsettings.feature.dns.presentation.LocalFilterSettings
import com.rbn.qtsettings.feature.dns.presentation.QueryHistory
import java.io.File
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DnsHistoryInstrumentedTest {
    @get:Rule val compose = createComposeRule()

    @Test fun systemAccessRequiresAnExplicitTapWhenPermissionIsMissing() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        var requests = 0
        compose.setContent {
            QuickTileSettingsTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) { LocalFilterSettings { requests++ } }
            }
        }
        compose.onNodeWithText("System und Sicherung").performScrollTo().performClick()
        compose.onNodeWithText("Autostart beim Import").assertExists()
        val grant = compose.onNodeWithText("Systemzugriff über Shizuku erteilen")
        compose.runOnIdle { assertEquals(0, requests) }
        if (com.rbn.qtsettings.platform.dns.AndroidDnsSystemGateway(app).hasPermission()) {
            grant.assertDoesNotExist()
        } else {
            grant.performScrollTo().performClick()
            compose.runOnIdle { assertEquals(1, requests) }
        }
    }

    @Test fun filterMenuKeepsHistoryWithoutSelfTest() {
        compose.setContent {
            QuickTileSettingsTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) { LocalFilterSettings() }
            }
        }
        compose.onNodeWithText("Filterlisten").assertExists()
        compose.onNodeWithText("Filter-Selbsttest").assertDoesNotExist()
        compose.onNodeWithText("DNS-Protokoll").assertExists()
        compose.onNodeWithText("DNS-Statistik").assertDoesNotExist()
        compose.onNodeWithText("Dynamisches DNS (DDNS)").assertExists()
        compose.onNodeWithText("DDNS einrichten").performScrollTo().performClick()
        compose.onNodeWithText("DuckDNS").assertIsSelected()
        compose.onNodeWithText("Speichern").assertIsNotEnabled()
        compose.onNodeWithText("DynDNS2").performClick()
        compose.onNodeWithText("HTTPS-Adresse des Anbieters").assertExists()
        compose.onNodeWithText("Abbrechen").performClick()
    }

    @Test fun domainSearchSeparatesCurrentRulesFromLoggedRequests() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val domain = "accounts.doubleclick.net"
        val file = File.createTempFile("rules", ".txt", app.cacheDir)
        val added = mutableListOf<String>()
        try {
            Blocklist.ensureLoaded(app)
            for ((label, rule) in listOf("Liste A" to "doubleclick.net", "Liste B" to domain, "Andere" to "other.example")) {
                file.writeText(rule)
                added += Blocklist.importFile(app, Uri.fromFile(file), label).url
            }
            QueryLog.enableRecording(true)
            QueryLog.clear()
            assertTrue(Blocklist.blockLocally(DnsMessage.Question("other.example", 1), -1))
            compose.setContent { QuickTileSettingsTheme { QueryHistory {} } }
            compose.onNodeWithText("Blockiert").performScrollTo().performClick()
            compose.onNodeWithText("Sperrlisten im Verlauf (1)").performScrollTo().performClick()
            compose.onNode(hasSetTextAction()).performScrollTo().performTextInput(domain)
            compose.waitUntil(5000) { compose.onAllNodesWithText("Auf 2 Sperrlisten").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText("• Liste A").performScrollTo().assertIsDisplayed()
            compose.onNodeWithText("• Liste B").performScrollTo().assertIsDisplayed()
            compose.onNodeWithText("Andere").assertDoesNotExist()
            compose.onNodeWithText("Keine passende lokale Sperre im gespeicherten Verlauf.").assertExists()
            assertEquals("other.example", QueryLog.snapshot().single().domain)
            assertTrue(Blocklist.blockLocally(DnsMessage.Question(domain, 1), -1))
            compose.onNodeWithContentDescription("Aktualisieren").performScrollTo().performClick()
            compose.onNodeWithText("Liste A").performScrollTo().performClick()
            compose.waitUntil(5000) { compose.onAllNodesWithText("Liste A · Filter entfernen").fetchSemanticsNodes().isNotEmpty() }
            compose.onNode(hasSetTextAction()).performScrollTo().assertTextContains(domain)
            compose.onNodeWithText("Liste A · Liste B").assertExists()
        } finally {
            QueryLog.enableRecording(false)
            added.forEach { Blocklist.removeList(app, it) }
            file.delete()
        }
    }

    @Test fun simultaneousAAndHttpsShareOneCardAndKeepIndividualDetails() {
        val domain = "grouped.probe.example"
        try {
            QueryLog.enableRecording(true)
            QueryLog.clear()
            // A real log timestamps each request; retry a fixture that crosses a second boundary.
            for (attempt in 1..5) {
                QueryLog.clear()
                val remaining = 1000 - System.currentTimeMillis() % 1000
                if (remaining < 300) Thread.sleep(remaining + 25)
                QueryLog.record(DnsMessage.Question(domain, 1), QueryStatus.BLOCKED, 1, -1, 3,
                    blockedBy = listOf("Gruppentest"))
                QueryLog.record(DnsMessage.Question(domain, 65), QueryStatus.BLOCKED, 2, -1, 0,
                    blockedBy = listOf("Gruppentest"))
                if (QueryLog.snapshot().map { it.time / 1000 }.distinct().size == 1) break
            }
            assertEquals(1, QueryLog.snapshot().map { it.time / 1000 }.distinct().size)
            compose.setContent { QuickTileSettingsTheme { QueryHistory {} } }
            compose.onAllNodesWithText(domain).assertCountEquals(1)
            compose.onNodeWithText("A · HTTPS · 2 DNS-Anfragen").performScrollTo().assertIsDisplayed()
            compose.onNodeWithText(domain).performScrollTo().performClick()
            compose.onNodeWithText("A · NXDOMAIN · 1 ms").performScrollTo().assertIsDisplayed()
            compose.onNodeWithText("HTTPS · NODATA · 2 ms").performScrollTo().assertIsDisplayed()
            assertEquals(2, QueryLog.snapshot().size)
        } finally {
            QueryLog.enableRecording(false)
        }
    }

    @Test fun expandedEntryKeepsBothSourceNamesAfterRemoval() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val file = File.createTempFile("source", ".txt", app.cacheDir)
        val added = mutableListOf<String>()
        val name = "sub.probe.example"
        try {
            Blocklist.ensureLoaded(app)
            for (label in listOf("Eins", "Zwei")) {
                file.writeText("probe.example")
                added += Blocklist.importFile(app, Uri.fromFile(file), label).url
            }
            assertTrue(Blocklist.inspect(name).blocked)
            QueryLog.enableRecording(true)
            QueryLog.record(DnsMessage.Question(name, 65), QueryStatus.BLOCKED, 0, -1, 3)
            assertTrue(Blocklist.addAllowed(app, "probe.example"))
            assertFalse(Blocklist.inspect(name).blocked)
            added.forEach { Blocklist.removeList(app, it) }
            added.clear()
            assertTrue(Blocklist.inspect(name).matches.isEmpty())
            compose.setContent { QuickTileSettingsTheme { QueryHistory {} } }
            compose.onNodeWithText("Eins · Zwei").performScrollTo().assertIsDisplayed()
            compose.onNodeWithText("Blockiert").performScrollTo().performClick()
            compose.onNodeWithText("Sperrlisten im Verlauf (2)").performScrollTo().performClick()
            compose.onNodeWithText("Zwei").performScrollTo().performClick()
            compose.onNodeWithText("Zwei · Filter entfernen").assertExists()
            compose.onNodeWithText(name).performScrollTo().performClick()
            compose.onNodeWithText("Blockiert durch Eins, Zwei").performScrollTo().assertIsDisplayed()
            compose.onNodeWithText("HTTPS").assertExists()
        } finally {
            QueryLog.enableRecording(false)
            Blocklist.removeAllowed(app, "probe.example")
            added.forEach { Blocklist.removeList(app, it) }
            file.delete()
        }
        assertTrue(QueryLog.snapshot().isEmpty())
    }
}
