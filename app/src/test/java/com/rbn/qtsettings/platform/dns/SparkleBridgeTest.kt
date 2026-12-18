package com.rbn.qtsettings.platform.dns

import android.Manifest
import android.content.Context
import android.provider.Settings
import cc.skysparkle.sparkledns.Blocklist
import cc.skysparkle.sparkledns.Prefs
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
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
class SparkleBridgeTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val host = "abc123.dns.nextdns.io"
    private val url = "https://dns.nextdns.io/abc123"
    private val gateway get() = AndroidDnsSystemGateway(app)
    private fun mode() = Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE)

    private fun pending() {
        shadowOf(app).grantPermissions(Manifest.permission.WRITE_SECURE_SETTINGS)
        assertTrue(gateway.apply(DnsTarget.Hostname(host)))
        SparkleBridge.setEnabled(app, true)
        app.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE).edit().putString("requested", host).apply()
    }

    @Test fun strictNextDnsWorksForDownloadsWithoutStartingVpn() {
        shadowOf(app).grantPermissions(Manifest.permission.WRITE_SECURE_SETTINGS)
        SparkleBridge.setEnabled(app, false)
        val prefs = Prefs(app)
        prefs.quickTileNextDnsProfile = ""
        assertTrue(gateway.apply(DnsTarget.Hostname(host)))
        assertEquals(url, prefs.resolve().url)
        prefs.quickTileNextDnsProfile = ""
        SparkleBridge.syncProfile(app)
        assertEquals(url, prefs.resolve().url)
        assertEquals("hostname", mode())
        assertFalse(SparkleBridge.owns(app))
    }

    @Test fun standaloneDohDoesNotRestoreAStaleNativeHostname() {
        shadowOf(app).grantPermissions(Manifest.permission.WRITE_SECURE_SETTINGS)
        val config = Prefs(app)
        val endpoint = "https://resolver.example/dns-query"
        assertTrue(config.saveDohProfile(null, "Independent", endpoint, "192.0.2.1"))
        SparkleBridge.setEnabled(app, true)
        val resolver = app.contentResolver
        Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, host)
        val bridge = app.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE)
        for (nativeMode in listOf("off", "opportunistic")) {
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, nativeMode)
            bridge.edit().putString("standaloneMode", nativeMode).putString("requestId", "standalone").commit()
            assertFalse(SparkleBridge.owns(app))
            assertTrue(SparkleBridge.canReconnect(app))
            assertFalse(SparkleBridge.connected(app, url, requireLease = true))
            assertTrue(SparkleBridge.connected(app, endpoint, requireLease = true))
            assertTrue(SparkleBridge.restore(app))
            assertEquals(nativeMode, mode())
            assertEquals(host, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
            assertNull(SparkleBridge.requestId(app))
        }
    }

    @Test fun independentDohBorrowsAndRestoresOriginalNativeStrictHost() {
        pending()
        val config = Prefs(app)
        val endpoint = "https://resolver.example/dns-query"
        assertTrue(config.saveDohProfile(null, "Independent", endpoint, "192.0.2.1"))
        assertFalse(SparkleBridge.connected(app, url))
        assertTrue(SparkleBridge.connected(app, endpoint))
        assertEquals("off", mode())
        assertEquals(DnsTarget.Hostname(host), gateway.read())
        assertTrue(SparkleBridge.restore(app))
        assertEquals("hostname", mode())
        assertEquals(host, Settings.Global.getString(app.contentResolver, PRIVATE_DNS_SPECIFIER))
    }

    @Test fun exactProfileOnly() {
        assertEquals("abc123", SparkleBridge.profile(host))
        assertEquals("abc123", SparkleBridge.profile("Phone.ABC123.dns.nextdns.io."))
        for (invalid in listOf("$host.example", "abc12.dns.nextdns.io", "https://$host", "$host..", "dns.nextdns.io")) {
            assertNull(SparkleBridge.profile(invalid))
        }
        val prefs = Prefs(app)
        prefs.quickTileNextDnsProfile = "invalid"
        assertEquals("", prefs.resolve().url)
        prefs.quickTileNextDnsProfile = "abc123"
        assertEquals(url, prefs.resolve().url)
    }

    @Test fun strictUntilReadyAndRestoredOnDisconnect() {
        pending()
        assertFalse(SparkleBridge.connected(app, "https://dns.nextdns.io/ffffff"))
        assertEquals("hostname", mode())
        assertTrue(SparkleBridge.connected(app, url))
        assertEquals("off", mode())
        assertEquals(DnsTarget.Hostname(host), gateway.read())
        assertTrue(SparkleBridge.restore(app))
        assertEquals("hostname", mode())
        assertEquals(host, Settings.Global.getString(app.contentResolver, PRIVATE_DNS_SPECIFIER))
        assertFalse(SparkleBridge.connected(app, url))
    }

    @Test fun deferredStopRestoresStrictDnsAfterTunClosesBeforeDisarmingRecoveryLease() {
        pending()
        app.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE).edit().putString("requestId", "closing").apply()
        assertTrue(SparkleBridge.connected(app, url))
        val lease = java.io.File(app.noBackupFilesDir, "dns.lease")
        lease.writeText("closing\n$host")
        try {
            assertFalse(SparkleBridge.stopped(app, "closing", releaseLease = false))
            assertEquals("off", mode())
            assertTrue("Recovery lease must survive until the TUN closes", lease.isFile)
            assertFalse(SparkleBridge.setKeepStrict(app, false))
            SparkleBridge.released(app, "stale")
            assertTrue(lease.isFile)
            SparkleBridge.released(app, "closing")
            assertEquals("hostname", mode())
            assertFalse(lease.isFile)
            assertTrue(SparkleBridge.setKeepStrict(app, false))
        } finally {
            SparkleBridge.released(app, "closing")
            lease.delete()
        }
    }

    @Test fun staleServiceStopCannotCancelANewerStart() {
        pending()
        app.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE).edit().putString("requestId", "new").apply()
        assertTrue(SparkleBridge.connected(app, url))
        assertFalse(SparkleBridge.stopped(app, "old"))
        assertEquals("off", mode())
        assertTrue(SparkleBridge.stopped(app, "new"))
        assertEquals("hostname", mode())
    }

    @Test fun handoverFollowsTheRestoredModeEvenAfterThePageReleasedOwnership() {
        pending()
        assertTrue(SparkleBridge.connected(app, url))
        assertTrue(SparkleBridge.restore(app))
        assertTrue(SparkleBridge.stopped(app, "released"))
        for (target in listOf(DnsTarget.Off, DnsTarget.Automatic)) {
            assertTrue(gateway.apply(target))
            assertFalse(SparkleBridge.stopped(app, "released"))
            assertEquals(target, gateway.read())
        }
    }

    @Test fun explicitOffWinsOverLateServiceCallback() {
        pending()
        assertTrue(SparkleBridge.connected(app, url))
        assertTrue(gateway.apply(DnsTarget.Off))
        SparkleBridge.restore(app)
        assertEquals(DnsTarget.Off, gateway.read())
        assertFalse(SparkleBridge.connected(app, url))
    }

    @Test fun externalChangeSurvivesProcessRecovery() {
        pending()
        assertTrue(SparkleBridge.connected(app, url))
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_MODE, "opportunistic")
        SparkleBridge.restore(app)
        assertEquals(DnsTarget.Automatic, gateway.read())
    }

    @Test fun localExceptionAlsoCoversChildrenButNotSiblings() {
        Blocklist.ensureLoaded(app)
        Blocklist.setEnabled(app, true)
        assertTrue(Blocklist.addCustom(app, "example.org"))
        assertTrue(Blocklist.addAllowed(app, "safe.example.org"))
        assertFalse(Blocklist.isBlocked("a.safe.example.org"))
        assertTrue(Blocklist.isBlocked("unsafe.example.org"))
        Blocklist.removeAllowed(app, "safe.example.org")
        assertTrue(Blocklist.isBlocked("a.safe.example.org"))
    }

    @Test fun missingRecoveryBindingLeavesStrictModeInPlace() {
        pending()
        assertFalse(SparkleBridge.connected(app, url, requireLease = true))
        assertEquals("hostname", mode())
    }

    @Test fun recoveryNeverOverwritesNewHostOrAutomaticMode() {
        pending()
        val lease = java.io.File(app.noBackupFilesDir, "dns.lease")
        lease.writeText("client\n$host")
        try {
            Settings.Global.putString(app.contentResolver, PRIVATE_DNS_MODE, "opportunistic")
            assertFalse(RecoveryLease.recover(app, "client"))
            assertEquals("opportunistic", mode())
            Settings.Global.putString(app.contentResolver, PRIVATE_DNS_SPECIFIER, "other.example")
            Settings.Global.putString(app.contentResolver, PRIVATE_DNS_MODE, "off")
            assertFalse(RecoveryLease.recover(app, "client"))
            assertEquals("off", mode())
        } finally {
            lease.delete()
        }
    }
}
