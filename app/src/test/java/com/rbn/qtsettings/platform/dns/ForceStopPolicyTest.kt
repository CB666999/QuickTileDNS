package com.rbn.qtsettings.platform.dns

import android.Manifest
import android.content.Context
import android.provider.Settings
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_MODE
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_SPECIFIER
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ForceStopPolicyTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val store get() = app.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE)
    private val host = "dns.quad9.net"
    private fun mode() = Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE)

    @Before fun init() {
        shadowOf(app).grantPermissions(Manifest.permission.WRITE_SECURE_SETTINGS)
        store.edit().clear().apply()
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_SPECIFIER, host)
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_MODE, "off")
    }

    @Test fun newDefaultNeverOverridesManualOff() {
        assertTrue(SparkleBridge.recoverAtLaunch(app))
        assertFalse(SparkleBridge.keepStrict(app))
        assertFalse(SparkleBridge.strictConfigured(app))
        assertEquals("off", mode())
    }

    @Test fun borrowedModeRecoversAndKeepsRestartToken() {
        store.edit().putString("requested", host).putString("requestId", "old").apply()
        assertTrue(SparkleBridge.recoverAtLaunch(app))
        assertEquals("hostname", mode())
        assertFalse(SparkleBridge.keepStrict(app))
        assertTrue(SparkleBridge.strictStillSelected(app))
        assertEquals("old", SparkleBridge.requestId(app))
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_SPECIFIER, "dns.google")
        assertFalse(SparkleBridge.strictStillSelected(app))
    }

    @Test fun deliberateCompatibilityChoiceSurvivesProcessRestart() {
        assertTrue(SparkleBridge.setKeepStrict(app, false))
        store.edit().putString("requested", host).apply()
        assertTrue(SparkleBridge.recoverAtLaunch(app))
        assertFalse(SparkleBridge.keepStrict(app))
        assertEquals("hostname", mode())
    }

    @Test fun previousStrictChoiceIsRemovedAndNormalVpnBorrowsOnlyAfterReady() {
        store.edit().putBoolean("keepStrict", true).putString("requested", host).putString("requestId", "old").apply()
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_MODE, "hostname")
        SparkleBridge.setEnabled(app, true)
        assertTrue(SparkleBridge.recoverAtLaunch(app))
        assertFalse(store.contains("keepStrict"))
        assertEquals("hostname", mode())
        assertTrue(SparkleBridge.connected(app, "https://dns.quad9.net/dns-query"))
        assertEquals("off", mode())
        assertTrue(SparkleBridge.stopped(app, "old"))
        assertEquals("hostname", mode())
    }

    @Test fun previousStrictSessionCannotReenableManuallyDisabledDns() {
        store.edit().putBoolean("keepStrict", true).putString("requested", host).putString("requestId", "old").apply()
        repeat(2) { assertTrue(SparkleBridge.recoverAtLaunch(app)) }
        assertNull(SparkleBridge.requestId(app))
        assertEquals("off", mode())
    }
}
