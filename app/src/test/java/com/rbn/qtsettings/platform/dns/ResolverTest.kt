package com.rbn.qtsettings.platform.dns

import android.Manifest
import android.content.Context
import android.provider.Settings
import cc.skysparkle.sparkledns.*
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_MODE
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ResolverTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val endpoint = "https://resolver.example/private/dns-query"
    private val host = "dot.example"

    @Test fun defaultsHaveProtectedBootstrap() {
        for (name in listOf("dns.quad9.net", "one.one.one.one", "dns.adguard-dns.com", "dns.google", "abc123.dns.nextdns.io")) {
            val server = requireNotNull(ResolverCatalog.standard(name.uppercase() + "."))
            assertTrue(server.url.startsWith("https://"))
            assertEquals(2, server.bootstrap.size)
        }
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), ResolverCatalog.standard("dns.quad9.net")?.bootstrap)
        assertNull(ResolverCatalog.standard("dns.quad9.net.example"))
    }

    @Test fun noSilentFallbackWhenSwitching() {
        val prefs = Prefs(app)
        prefs.quickTileNextDnsProfile = "abc123"
        assertEquals("tls://abc123.dns.nextdns.io:853", prefs.resolve().url)
        prefs.select(host)
        assertEquals("tls://dot.example:853", prefs.resolve().url)
        assertFalse(prefs.configure(host, endpoint, "192.0.2.1"))
        prefs.select("dns.quad9.net")
        assertEquals("tls://dns.quad9.net:853", Prefs(app).resolve().url)
        prefs.select("http://bad.example")
        assertEquals("", Prefs(app).resolve().url)
    }

    @Test fun oldProtocolChoiceMigratesToDotAndCannotBeReenabled() {
        val prefs = Prefs(app)
        val next = "abc123.dns.nextdns.io"
        app.getSharedPreferences("doh", Context.MODE_PRIVATE).edit()
            .putString("transport:$next", "DOH").commit()
        assertEquals(DnsTransport.DOT, prefs.transportChoice(next))
        assertEquals("tls://$next:853", prefs.provider(next)?.url)
        assertFalse(prefs.setTransport(next, DnsTransport.DOH))
        assertFalse(prefs.chooseHostnameTransport(next, DnsTransport.DOH))
        assertTrue(prefs.setTransport(next, DnsTransport.DOT))
        assertNull(prefs.httpsProvider(next))
        assertFalse(prefs.setTransport("https://invalid.example", DnsTransport.DOT))
    }

    @Test fun independentHttpsActionsCanNeverChangeNativeChoice() {
        val prefs = Prefs(app)
        prefs.select(host)
        assertFalse(prefs.saveDohProfile(null, "Profile A", "https://resolver.example/a"))
        assertFalse(prefs.chooseDohProfile("legacy"))
        assertNull(prefs.selectedDohId())
        assertNull(prefs.selectedDohProvider())
        assertTrue(prefs.dohProfiles().isEmpty())
        assertEquals("tls://dot.example:853", prefs.resolve().url)
    }

    @Test fun existingDohProfileIsArchivedWithoutActivatingOrDeletingIt() {
        val prefs = Prefs(app)
        val old = CustomServer("legacy", "https://resolver.example/dns-query", "192.0.2.1", label = "Legacy")
        val store = app.getSharedPreferences("doh", Context.MODE_PRIVATE)
        val raw = CustomServers.encode(listOf(old))
        store.edit().putString("doh_profiles", raw).putString("selected_doh_profile", old.id).commit()
        prefs.select(host)
        assertTrue(prefs.dohProfiles().isEmpty())
        assertNull(prefs.selectedDohId())
        assertNull(prefs.selectedDohProvider())
        assertFalse(prefs.chooseDohProfile(old.id))
        assertTrue(prefs.resolve().isDot)
        assertEquals(raw, store.getString("doh_profiles", ""))
    }

    @Test fun oldHttpsClientIsRejectedBeforeOpeningAnySocket() {
        val candidate = requireNotNull(ResolverCatalog.standard("dns.quad9.net"))
        val client = DohClient(app, candidate) { fail("DoH must not create a socket"); false }
        try {
            assertThrows(java.io.IOException::class.java) { client.query(DnsMessage.buildQuery("example.org")) }
        } finally { client.shutdown() }
    }

    @Test fun invalidResolversStayDisabled() {
        assertEquals(emptyList<String>(), ResolverCatalog.custom(host, endpoint)?.bootstrap)
        for (ip in listOf("dns.example", "1.2.3.400", "::1", "127.0.0.1", "1.1.1.1,wrong"))
            assertNull(ResolverCatalog.custom(host, endpoint, ip))
        for (url in listOf("http://x.example/query", "https://u@x.example/path", endpoint+"?token=abc", endpoint+"#id"))
            assertNull(ResolverCatalog.custom(host, url, "192.0.2.1"))
    }

    @Test fun quad9ReadyRestoresStrictDnsAndPreservesCustomLists() {
        shadowOf(app).grantPermissions(Manifest.permission.WRITE_SECURE_SETTINGS)
        val gateway = AndroidDnsSystemGateway(app)
        val target = DnsTarget.Hostname("dns.quad9.net")
        SparkleBridge.setEnabled(app, false)
        Blocklist.ensureLoaded(app)
        Blocklist.setEnabled(app, true)
        assertTrue(Blocklist.addCustom(app, "blocked.example"))
        assertTrue(gateway.apply(target))
        SparkleBridge.setEnabled(app, true)
        app.getSharedPreferences("sparkle_bridge", Context.MODE_PRIVATE).edit().putString("requested", target.value).apply()
        assertFalse(SparkleBridge.connected(app, "https://dns.nextdns.io/abc123"))
        assertTrue(SparkleBridge.connected(app, "tls://dns.quad9.net:853"))
        assertTrue(Blocklist.isBlocked("sub.blocked.example"))
        assertTrue(SparkleBridge.restore(app))
        assertEquals("hostname", Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE))
        assertEquals(target, gateway.read())
    }
}
