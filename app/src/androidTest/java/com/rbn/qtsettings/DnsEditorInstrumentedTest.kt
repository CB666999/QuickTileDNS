package com.rbn.qtsettings

import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.assertIsEnabled
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.assertIsSelected
import cc.skysparkle.sparkledns.DnsTransport
import cc.skysparkle.sparkledns.Prefs
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.ViewModelProvider
import androidx.test.platform.app.InstrumentationRegistry
import com.rbn.qtsettings.app.AppStores
import com.rbn.qtsettings.feature.dns.presentation.DnsSettingsAction
import com.rbn.qtsettings.feature.dns.presentation.DnsSettingsViewModel
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class DnsEditorInstrumentedTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    @Test fun hostnameDialogOffersBothProtocolsAndSavesOnlyOnConfirmation() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        compose.dismissInitialDialogsIfPresent(context)
        val store = AppStores.getInstance(context).dns
        val prefs = Prefs(context)
        val host = "abc123.dns.nextdns.io"
        val previous = prefs.transportChoice(host)
        var id = ""
        try {
            compose.runOnIdle {
                prefs.setTransport(host, DnsTransport.DOT)
                store.add("Protocol test", host)
                id = store.read().providers.last { it.name == "Protocol test" }.id
                ViewModelProvider(compose.activity)[DnsSettingsViewModel::class.java].onAction(DnsSettingsAction.Edit(id))
            }
            compose.onNodeWithText("DNS-over-TLS (DoT)").performScrollTo().assertIsSelected()
            compose.onNodeWithText("DNS-over-HTTPS (DoH)").performScrollTo().performClick()
            compose.onNodeWithText(context.getString(R.string.dialog_cancel)).performClick()
            compose.runOnIdle {
                assertEquals(DnsTransport.DOT, prefs.transportChoice(host))
                ViewModelProvider(compose.activity)[DnsSettingsViewModel::class.java].onAction(DnsSettingsAction.Edit(id))
            }
            compose.onNodeWithText("DNS-over-HTTPS (DoH)").performScrollTo().performClick()
            compose.onNodeWithText(context.getString(R.string.dialog_save)).performClick()
            compose.runOnIdle { assertEquals(DnsTransport.DOH, prefs.transportChoice(host)) }
        } finally {
            compose.runOnIdle {
                if (id.isNotEmpty()) store.delete(id)
                if (previous == null) prefs.clearTransportChoice(host) else prefs.setTransport(host, previous)
            }
        }
    }

    @Test fun dohDialogSavesWithoutHostnameAndDoesNotCreateNativeEntry() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        compose.dismissInitialDialogsIfPresent(context)
        val store = AppStores.getInstance(context).dns
        val before = store.read().providers
        val prefs = Prefs(context)
        val previous = prefs.selectedDohId()
        val existing = prefs.dohProfiles().map { it.id }.toSet()
        try {
            compose.runOnIdle {
                ViewModelProvider(compose.activity)[DnsSettingsViewModel::class.java]
                    .onAction(DnsSettingsAction.Edit(null))
            }
            compose.onNodeWithText("DNS-over-HTTPS (DoH)").performScrollTo().performClick()
            compose.onNodeWithText("DNS-over-HTTPS (DoH)").assertIsSelected()
            compose.onNodeWithTag("dns-editor-hostname").assertDoesNotExist()
            compose.onNodeWithTag("dns-editor-name").performScrollTo().performTextReplacement("Independent DoH")
            compose.onNodeWithTag("dns-editor-doh-url").performScrollTo().performTextReplacement("https://resolver.example/dns-query")
            compose.onNodeWithTag("dns-editor-name").assertTextContains("Independent DoH")
            compose.onNodeWithTag("dns-editor-doh-url").assertTextContains("https://resolver.example/dns-query")
            compose.onAllNodes(hasSetTextAction()).assertCountEquals(2)
            compose.runOnIdle {
                val draft = ViewModelProvider(compose.activity)[DnsSettingsViewModel::class.java].editor.value
                assertTrue("DoH draft must be independent", draft.standalone)
                assertEquals("Independent DoH", draft.name)
                assertEquals("https://resolver.example/dns-query", draft.dohUrl)
            }
            compose.onNodeWithText(context.getString(R.string.dialog_save)).assertIsEnabled().performClick()
            compose.runOnIdle {
                val vm = ViewModelProvider(compose.activity)[DnsSettingsViewModel::class.java]
                assertFalse("Save left the editor open: " + vm.editor.value.transportError, vm.editor.value.visible)
                val added = prefs.dohProfiles().filter { it.id !in existing }
                assertEquals("Exactly one profile must be persisted", 1, added.size)
                val profile = added.single()
                val rows = store.read().providers
                assertEquals(before, rows.filter { it.target.dohProfileId != profile.id })
                val matching = rows.filter { it.target.dohProfileId == profile.id }
                assertEquals("Exactly one unified row must be published", 1, matching.size)
                assertEquals("https://resolver.example/dns-query", matching.single().target.value)
                assertEquals(profile.id, prefs.selectedDohId())
                assertEquals("Independent DoH", prefs.selectedDohProvider()?.name)
                assertEquals("https://resolver.example/dns-query", prefs.selectedDohProvider()?.url)
                assertEquals(emptyList<String>(), prefs.selectedDohProvider()?.bootstrap)
            }
        } finally {
            compose.runOnIdle {
                prefs.dohProfiles().filter { it.id !in existing }.forEach { prefs.deleteDohProfile(it.id) }
                prefs.chooseDohProfile(previous)
            }
        }
    }

    @Test fun draftSurvivesActivityRecreation_cancelLeavesStoredProvidersUntouched() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        compose.dismissInitialDialogsIfPresent(context)
        val store = AppStores.getInstance(context).dns
        val before = store.read().providers
        compose.runOnIdle {
            ViewModelProvider(compose.activity)[DnsSettingsViewModel::class.java]
                .onAction(DnsSettingsAction.Edit(null))
        }
        compose.onAllNodes(hasSetTextAction())[0].performTextReplacement("Unsaved DNS")
        compose.onAllNodes(hasSetTextAction())[1].performTextReplacement("draft.example.com")
        compose.activityRule.scenario.recreate()
        compose.onAllNodes(hasSetTextAction())[0].assertTextContains("Unsaved DNS")
        compose.onAllNodes(hasSetTextAction())[1].assertTextContains("draft.example.com")
        compose.onNodeWithText(context.getString(R.string.dialog_cancel)).performClick()
        compose.runOnIdle { assertEquals(before, store.read().providers) }
    }
}
