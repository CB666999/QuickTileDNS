package com.rbn.qtsettings.platform.dns

import android.Manifest
import android.content.Context
import android.content.Intent
import android.provider.Settings
import cc.skysparkle.sparkledns.DohVpnService
import cc.skysparkle.sparkledns.Prefs
import cc.skysparkle.sparkledns.isDot
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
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
import org.robolectric.shadows.ShadowVpnService

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class Quad9ReconnectTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val host = "dns.quad9.net"
    private val target = DnsTarget.Hostname(host)
    private fun mode() = Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE)

    @Before fun init() {
        shadowOf(app).grantPermissions(Manifest.permission.WRITE_SECURE_SETTINGS)
        app.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE).edit().clear().commit()
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_SPECIFIER, host)
        Settings.Global.putString(app.contentResolver, PRIVATE_DNS_MODE, "hostname")
        SparkleBridge.setEnabled(app, true)
    }

    @Test fun failedStrictStartCanReconnectAfterConsentWithoutDroppingDnsEarly() {
        val gateway = AndroidDnsSystemGateway(app)
        assertTrue(SparkleBridge.setKeepStrict(app, true))
        ShadowVpnService.setPrepareResult(null)
        assertTrue(gateway.apply(target))
        val failed = requireNotNull(SparkleBridge.requestId(app))
        assertEquals(DohVpnService.ACTION_START, shadowOf(app).nextStartedService?.action)
        assertTrue(SparkleBridge.keepStrict(app))
        assertTrue(SparkleBridge.stopped(app, failed))
        assertEquals("hostname", mode())
        assertTrue(SparkleBridge.setKeepStrict(app, false))
        assertTrue(gateway.apply(target))
        val retry = requireNotNull(SparkleBridge.requestId(app))
        assertNotEquals(failed, retry)
        assertEquals(DohVpnService.ACTION_START, shadowOf(app).nextStartedService?.action)
        assertEquals(target, gateway.read())
        assertEquals("hostname", mode())
        val resolver = Prefs(app).resolve()
        assertEquals("tls://dns.quad9.net:853", resolver.url)
        // The fixed authenticated bootstrap now belongs to DotBootstrap, not HTTPS profile metadata.
        assertTrue(resolver.isDot)
        assertTrue(resolver.bootstrap.isEmpty())
        assertFalse(SparkleBridge.connected(app, resolver.url, requireLease = true))
        assertEquals("hostname", mode())
        assertTrue(SparkleBridge.stopped(app, retry))
    }

    @Test fun missingVpnGrantCannotDisablePrivateDns() {
        ShadowVpnService.setPrepareResult(Intent("permission"))
        assertTrue(SparkleBridge.setKeepStrict(app, false))
        assertFalse(AndroidDnsSystemGateway(app).apply(target))
        assertNull(SparkleBridge.requestId(app))
        assertEquals("hostname", mode())
    }
}
