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
import cc.skysparkle.sparkledns.isDot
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

    @Test fun hostnameDialogOffersOnlyDotAndCancelPreservesProviders() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        compose.dismissInitialDialogsIfPresent(context)
        val store = AppStores.getInstance(context).dns
        val before = store.read().providers
        compose.runOnIdle {
            ViewModelProvider(compose.activity)[DnsSettingsViewModel::class.java].onAction(DnsSettingsAction.Edit(null))
        }
        compose.onNodeWithText("DNS-over-TLS (DoT)").performScrollTo().assertExists()
        compose.onNodeWithText("DNS-over-HTTPS (DoH)").assertDoesNotExist()
        compose.onNodeWithTag("dns-editor-doh-url").assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.dialog_cancel)).performClick()
        compose.runOnIdle { assertEquals(before, store.read().providers) }
    }

    @Test fun editorSavesNativeHostnameAndNeverCreatesHttpsProfile() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        compose.dismissInitialDialogsIfPresent(context)
        val store = AppStores.getInstance(context).dns
        val prefs = Prefs(context)
        val host = "dot-editor.example"
        var id: String? = null
        try {
            compose.runOnIdle {
                ViewModelProvider(compose.activity)[DnsSettingsViewModel::class.java].onAction(DnsSettingsAction.Edit(null))
            }
            compose.onNodeWithTag("dns-editor-name").performScrollTo().performTextReplacement("DoT editor")
            compose.onNodeWithTag("dns-editor-hostname").performScrollTo().performTextReplacement(host)
            compose.onNodeWithText(context.getString(R.string.dialog_save)).assertIsEnabled().performClick()
            compose.runOnIdle {
                val entry = store.read().providers.single { it.name == "DoT editor" }
                id = entry.id
                assertEquals(host, entry.target.value)
                assertTrue(prefs.provider(host)!!.isDot)
                assertTrue(prefs.dohProfiles().isEmpty())
            }
        } finally { compose.runOnIdle { id?.let(store::delete); prefs.clearTransportChoice(host) } }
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
