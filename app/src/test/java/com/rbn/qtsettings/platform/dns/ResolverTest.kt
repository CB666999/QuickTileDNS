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
        assertEquals("NextDNS", prefs.resolve().name)
        prefs.select(host)
        assertEquals("tls://dot.example:853", prefs.resolve().url)
        assertTrue(prefs.resolve().isDot)
        assertTrue(prefs.configure(host, endpoint, "192.0.2.1, 192.0.2.2"))
        assertEquals(endpoint, Prefs(app).resolve().url)
        prefs.select("dns.quad9.net")
        assertEquals("Quad9", Prefs(app).resolve().name)
        prefs.select(host)
        assertEquals(endpoint, Prefs(app).resolve().url)
        prefs.resetEndpoint(host)
        assertTrue(Prefs(app).resolve().isDot)
        prefs.select("http://bad.example")
        assertEquals("", Prefs(app).resolve().url)
    }

    @Test fun protocolChoicePersistsPerHostWithoutLosingEndpoint() {
        val prefs = Prefs(app)
        val next = "abc123.dns.nextdns.io"
        assertFalse(requireNotNull(prefs.provider(next)).isDot)
        assertTrue(prefs.setTransport(next.uppercase() + ".", DnsTransport.DOT))
        assertEquals("tls://$next:853", Prefs(app).provider(next)?.url)
        prefs.quickTileNextDnsProfile = "abc123"
        assertTrue(prefs.resolve().isDot)
        assertFalse(requireNotNull(prefs.provider("dns.quad9.net")).isDot)
        assertTrue(prefs.setTransport(next, DnsTransport.DOH))
        assertEquals("https://dns.nextdns.io/abc123", prefs.resolve().url)
        assertFalse(prefs.setTransport(host, DnsTransport.DOH))
        assertTrue(requireNotNull(prefs.provider(host)).isDot)
        assertTrue(prefs.configure(host, endpoint, "192.0.2.1,192.0.2.2"))
        assertTrue(prefs.setTransport(host, DnsTransport.DOT))
        assertTrue(requireNotNull(prefs.provider(host)).isDot)
        assertEquals(endpoint, prefs.httpsProvider(host)?.url)
        assertTrue(prefs.setTransport(host, DnsTransport.DOH))
        assertEquals(endpoint, Prefs(app).provider(host)?.url)
        assertEquals(listOf("192.0.2.1", "192.0.2.2"), prefs.provider(host)?.bootstrap)
        prefs.resetEndpoint(host)
        assertTrue(requireNotNull(prefs.provider(host)).isDot)
        assertFalse(prefs.setTransport("https://invalid.example", DnsTransport.DOT))
    }

    @Test fun independentProfilesHaveSeparateIdentityAndNeverChangeNativeChoice() {
        val prefs = Prefs(app)
        prefs.select(host)
        assertTrue(prefs.setTransport(host, DnsTransport.DOT))
        assertTrue(prefs.saveDohProfile(null, "Profile A", "https://resolver.example/a"))
        val first = requireNotNull(prefs.selectedDohId())
        assertTrue(prefs.saveDohProfile(null, "Profile B", "https://resolver.example/b"))
        val second = requireNotNull(prefs.selectedDohId())
        assertNotEquals(first, second)
        assertEquals("https://resolver.example/b", Prefs(app).resolve().url)
        assertTrue(prefs.provider(host)!!.isDot)
        assertTrue(prefs.chooseDohProfile(first))
        assertEquals("https://resolver.example/a", Prefs(app).filterProvider(null)?.url)
        assertFalse(prefs.saveDohProfile(first, "bad", "http://resolver.example/a"))
        assertEquals("https://resolver.example/a", prefs.resolve().url)
        assertTrue(prefs.chooseDohProfile(null))
        assertTrue(prefs.resolve().isDot)
        assertEquals(2, prefs.dohProfiles().size)
        assertTrue(prefs.chooseDohProfile(second))
        assertTrue(prefs.deleteDohProfile(second))
        assertNull(prefs.selectedDohId())
        assertEquals(first, prefs.dohProfiles().single().id)
    }

    @Test fun existingDohProfileAutomaticallyMigratesWithoutLosingSelection() {
        val prefs = Prefs(app)
        val old = CustomServer("legacy", "https://resolver.example/dns-query", "192.0.2.1", label = "Legacy")
        app.getSharedPreferences("doh", Context.MODE_PRIVATE).edit()
            .putString("doh_profiles", CustomServers.encode(listOf(old)))
            .putString("selected_doh_profile", old.id).commit()
        val migrated = prefs.dohProfiles().single()
        assertEquals(old.id, migrated.id)
        assertEquals(old.url, migrated.url)
        assertEquals(old.name, migrated.name)
        assertEquals("", migrated.bootstrap)
        assertEquals(old.id, prefs.selectedDohId())
        assertEquals(emptyList<String>(), prefs.selectedDohProvider()?.bootstrap)
        assertTrue(prefs.saveDohProfile(old.id, "Renamed", old.url))
        assertEquals(old.id, prefs.selectedDohId())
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
        assertTrue(SparkleBridge.connected(app, "https://dns.quad9.net/dns-query"))
        assertTrue(Blocklist.isBlocked("sub.blocked.example"))
        assertTrue(SparkleBridge.restore(app))
        assertEquals("hostname", Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE))
        assertEquals(target, gateway.read())
    }
}
