package com.rbn.qtsettings.platform.dns

import android.Manifest
import android.content.Context
import android.provider.Settings
import cc.skysparkle.sparkledns.*
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_MODE
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_SPECIFIER
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class StrictSessionTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val bridge get() = app.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE)

    @Test fun strictModeDoesNotBorrowSettingsEvenWithoutARecoveryProcess() {
        shadowOf(app).grantPermissions(Manifest.permission.WRITE_SECURE_SETTINGS)
        assertTrue(SparkleBridge.setKeepStrict(app, true))
        SparkleBridge.setEnabled(app, true)
        val resolver = app.contentResolver
        Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "hostname")
        for (host in listOf("dns.quad9.net", "abc123.dns.nextdns.io", "dot.example")) {
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, host)
            bridge.edit().putString("requested", host).putString("requestId", "running").apply()
            assertFalse(SparkleBridge.setKeepStrict(app, false))
            assertTrue(SparkleBridge.connected(app, Prefs(app).provider(host)!!.url, requireLease = true))
            // Simulate process loss without calling onStopping, onDestroy or the recovery job.
            bridge.edit().remove("requested").remove("requestId").apply()
            assertEquals("hostname", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            assertEquals(host, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
        }
    }

    @Test fun strictModeRejectsOffAndDoesNotUndoAnExternalChange() {
        shadowOf(app).grantPermissions(Manifest.permission.WRITE_SECURE_SETTINGS)
        assertTrue(SparkleBridge.setKeepStrict(app, true))
        SparkleBridge.setEnabled(app, true)
        val host = "dns.quad9.net"
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_SPECIFIER, host)
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_MODE, "off")
        bridge.edit().putString("requested", host).apply()
        assertFalse(SparkleBridge.connected(app, Prefs(app).provider(host)!!.url))
        assertTrue(SparkleBridge.restore(app))
        assertEquals("off", Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE))
    }

    @Test fun recordingSurvivesCustomAndStandardProviderSwitches() {
        val prefs = Prefs(app)
        prefs.setQueryRecording(true)
        QueryLog.clear()
        try {
            for (host in listOf("dns.quad9.net", "abc123.dns.nextdns.io", "dot.example", "custom.example")) {
                if (host == "custom.example") assertFalse(prefs.configure(host, "https://resolver.example/query", "192.0.2.1"))
                prefs.select(host)
                val provider = Prefs(app).resolve()
                Prefs(app).restoreQueryRecording()
                QueryLog.record(DnsMessage.Question("check.example", 1), QueryStatus.OK, 1, -1, 0, provider.name, provider.protocolName)
                assertEquals(provider.name, QueryLog.snapshot().first().resolver)
            }
            assertEquals(listOf("DoT", "DoT", "DoT", "DoT"), QueryLog.snapshot().map { it.protocol })
        } finally { prefs.setQueryRecording(false) }
    }
}
