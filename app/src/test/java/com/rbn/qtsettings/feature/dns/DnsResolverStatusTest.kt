package com.rbn.qtsettings.feature.dns

import cc.skysparkle.sparkledns.CustomServer
import cc.skysparkle.sparkledns.ResolverCatalog
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
import com.rbn.qtsettings.feature.dns.presentation.DnsSettingsState
import com.rbn.qtsettings.feature.dns.presentation.statusName
import org.junit.Assert.*
import org.junit.Test

class DnsResolverStatusTest {
    private val host = "abc123.dns.nextdns.io"
    private val https = requireNotNull(ResolverCatalog.standard(host))
    private val tls = requireNotNull(ResolverCatalog.dot(host))
    private val profile = CustomServer("test-profile", https.url, label = "NextDNS")

    @Test fun activeProtocolComesFromTheRunningResolverNotNativeHostname() {
        val state = DnsSettingsState(active = DnsTarget.Hostname(host), activeResolver = https)
        assertEquals("NextDNS (DoH)", state.activeResolver!!.statusName())
        assertEquals("https://dns.nextdns.io/abc123", state.activeResolver.url)
        val native = state.copy(activeResolver = tls)
        assertTrue(native.activeResolver!!.statusName().endsWith("(DoT)"))
    }

    @Test fun independentDohOverridesNativeOffAutomaticAndHostname() {
        for (target in listOf(DnsTarget.Off, DnsTarget.Automatic, DnsTarget.Hostname(host))) {
            val state = DnsSettingsState(active = target, activeResolver = https,
                dohProfiles = listOf(profile), selectedDohId = profile.id)
            assertEquals(profile.id, state.activeDohId)
            assertNull(state.activeNativeTarget)
        }
    }

    @Test fun selectionAloneNeverMarksDohActiveAndRouteLossClearsTheBadge() {
        val selected = DnsSettingsState(active = DnsTarget.Off, dohProfiles = listOf(profile),
            selectedDohId = profile.id)
        assertNull(selected.activeDohId)
        assertEquals(DnsTarget.Off, selected.activeNativeTarget)
        val pending = selected.copy(tunnelStatus = "DNS wird geprüft")
        assertNull(pending.activeDohId)
        assertNull(pending.activeNativeTarget)
        val wrongResolver = selected.copy(activeResolver = tls)
        assertNull(wrongResolver.activeDohId)
        assertNull(wrongResolver.activeNativeTarget)
    }
}
