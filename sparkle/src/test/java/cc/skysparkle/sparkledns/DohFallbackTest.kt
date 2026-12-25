package cc.skysparkle.sparkledns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DohFallbackTest {

    @Test fun quad9UsesItsOwnDohEndpointWithLiteralAddresses() {
        val doh = requireNotNull(DohFallbackPlan.provider("dns.quad9.net"))
        assertEquals("https://dns.quad9.net/dns-query", doh.url)
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), doh.bootstrap)
        assertFalse(doh.isDot)
    }

    @Test fun everyCatalogResolverMapsToTheSameProvider() {
        assertEquals("https://cloudflare-dns.com/dns-query", DohFallbackPlan.provider("one.one.one.one")?.url)
        assertEquals("https://dns.adguard-dns.com/dns-query", DohFallbackPlan.provider("dns.adguard-dns.com")?.url)
        assertEquals("https://dns.google/dns-query", DohFallbackPlan.provider("dns.google")?.url)
        assertEquals("https://dns.nextdns.io/a1b2c3", DohFallbackPlan.provider("a1b2c3.dns.nextdns.io")?.url)
    }

    @Test fun unknownResolverUsesTheRfc8484PathOnTheSameHost() {
        val doh = requireNotNull(DohFallbackPlan.provider("dns.example.org"))
        assertEquals("https://dns.example.org/dns-query", doh.url)
        assertTrue(doh.bootstrap.isEmpty())
    }

    @Test fun ownHttpsUrlWins() {
        val doh = requireNotNull(DohFallbackPlan.provider("dns.quad9.net", " https://doh.example.net/q "))
        assertEquals("https://doh.example.net/q", doh.url)
    }

    @Test fun invalidOwnUrlKeepsTheAutomaticPath() {
        for (bad in listOf("http://doh.example.net/q", "https://doh.example.net:8443/q",
            "https://user:pw@doh.example.net/q", "https://doh.example.net/q?x=1", "not a url")) {
            assertNull(bad, DohFallbackPlan.validOwn(bad))
            assertEquals(bad, "https://dns.quad9.net/dns-query", DohFallbackPlan.provider("dns.quad9.net", bad)?.url)
        }
    }

    @Test fun invalidDotHostHasNoEmergencyPath() {
        assertNull(DohFallbackPlan.provider("not a host"))
        assertNull(DohFallbackPlan.provider(""))
    }

    @Test fun answerMustMatchTheQuestionAndKeepTheClientId() {
        val query = DnsMessage.buildQuery("example.org")
        val reply = DnsMessage.servfail(query)!!.also { put16(it, 0, 0) }
        val checked = validDohAnswer(query, reply)
        assertEquals(query[0], checked[0])
        assertEquals(query[1], checked[1])
    }

    @Test fun foreignOrMalformedAnswersAreRejected() {
        val query = DnsMessage.buildQuery("example.org")
        val other = DnsMessage.servfail(DnsMessage.buildQuery("example.net"))!!
        for (bad in listOf(other, query, ByteArray(5))) {
            try {
                validDohAnswer(query, bad)
                fail("accepted a reply that does not answer the question")
            } catch (_: DohResponseException) { }
        }
    }

    @Test fun firstDotFailureSendsLookupsToDohFirstUntilDotWorksOrTheWindowEnds() {
        var now = 1_000L
        val state = DohFallbackState({ now }, activeMs = 60_000L)
        assertFalse(state.active())
        state.dotFailed()
        assertTrue(state.active())
        now += 59_999
        assertTrue(state.active())
        now += 1
        assertFalse(state.active())

        state.dotFailed()
        now += 30_000
        state.dotFailed()
        now += 59_999
        assertTrue("a further DoT failure extends the window", state.active())
        state.dotWorks()
        assertFalse(state.active())
    }

    @Test fun failedDohAttemptsGetShortBoundedLabels() {
        assertEquals("HTTP_503", dohFailureLabel(DohResponseException("DoH HTTP 503")))
        assertEquals("CONTENT_TYPE", dohFailureLabel(DohResponseException("DoH content type")))
        assertEquals("INVALID_ANSWER", dohFailureLabel(DohResponseException("DoH invalid answer")))
        assertEquals("TIMEOUT", dohFailureLabel(java.net.SocketTimeoutException("x")))
        assertEquals("TLS", dohFailureLabel(javax.net.ssl.SSLHandshakeException("x")))
        assertEquals("IO", dohFailureLabel(java.io.IOException("x")))
        assertTrue(dohFailureLabel(DohResponseException("DoH " + "x".repeat(200))).length <= 24)
    }

    @Test fun transportRefusesPlainHttp() {
        try {
            DohHttpsTransport(DohProvider("x", "x", "http://dns.example.org/dns-query"), { true }) { _, _ -> emptyList() }
            fail("plain HTTP must be refused")
        } catch (_: IllegalArgumentException) { }
    }

    @Test fun ownSecondProviderGetsFixedAddressesForOutages() {
        val doh = requireNotNull(DohFallbackPlan.validOwn("https://security.cloudflare-dns.com/dns-query"))
        assertEquals(listOf("1.1.1.2", "1.0.0.2"), doh.bootstrap)
        assertEquals(listOf("194.242.2.4"), DohFallbackPlan.validOwn("https://base.dns.mullvad.net/dns-query")?.bootstrap)
        assertTrue(requireNotNull(DohFallbackPlan.validOwn("https://doh.example.net/q")).bootstrap.isEmpty())
    }

    @Test fun rememberedAddressBridgesABootstrapOutage() {
        var outage = false
        val ip = java.net.InetAddress.getByAddress("doh.example.net", byteArrayOf(203.toByte(), 0, 113, 7))
        val transport = DohHttpsTransport(DohProvider("x", "x", "https://doh.example.net/dns-query"), { true }) { _, _ ->
            if (outage) throw java.io.IOException("primary resolver refuses this client") else listOf(ip)
        }
        transport.prewarm()
        outage = true
        assertEquals(listOf(ip), transport.addresses("doh.example.net"))
        try {
            transport.addresses("other.example.net")
            fail("only the DoH host may be resolved")
        } catch (_: java.net.UnknownHostException) { }
        transport.close()
    }

    @Test fun withoutAnyResolutionTheLookupFails() {
        val transport = DohHttpsTransport(DohProvider("x", "x", "https://doh.example.net/dns-query"), { true }) { _, _ ->
            throw java.io.IOException("down")
        }
        try {
            transport.addresses("doh.example.net")
            fail("no address must not become a guess")
        } catch (_: java.net.UnknownHostException) { }
        transport.close()
    }
}

class ForeignFallbackTest {
    @Test fun otherOperatorIsForeignSameOperatorIsNot() {
        org.junit.Assert.assertTrue(foreignFallback("tls://dns.quad9.net", "security.cloudflare-dns.com"))
        org.junit.Assert.assertTrue(foreignFallback("dns.quad9.net", "dns.google"))
        org.junit.Assert.assertFalse(foreignFallback("tls://dns.quad9.net", "dns.quad9.net"))
        org.junit.Assert.assertFalse(foreignFallback("dns11.quad9.net", "dns.quad9.net"))
        org.junit.Assert.assertFalse(foreignFallback("tls://dns.quad9.net", null))
        org.junit.Assert.assertEquals("dns.quad9.net", urlHost("https://dns.quad9.net:443/dns-query"))
    }

    @Test fun foreignAnswersExpireAfterThirtySeconds() {
        var now = 0L
        val cache = DnsCache(clock = { now })
        val query = DnsMessage.buildQuery("on.quad9.net")
        val answer = dnsResponse(query, ttls = listOf(3600, 600))
        val capped = cache.capTtls(answer, FOREIGN_FALLBACK_MAX_TTL)
        cache.put(query, capped, FOREIGN_FALLBACK_MAX_TTL, staleOk = false)
        org.junit.Assert.assertNotNull(cache.get(query))
        now = 31_000
        org.junit.Assert.assertNull("foreign answer must not outlive 30 s", cache.get(query))
        org.junit.Assert.assertNull("foreign answer must never be served stale", cache.getStale(query))
        org.junit.Assert.assertFalse(cache.hasStale(query))
        val own = DnsMessage.buildQuery("example.org")
        cache.put(own, dnsResponse(own, ttls = listOf(60)))
        now += 61_000
        org.junit.Assert.assertNotNull("own resolver answers stay usable stale", cache.getStale(own))
        org.junit.Assert.assertEquals(30L, answerTtl(capped, 0))
        org.junit.Assert.assertEquals(30L, answerTtl(capped, 1))
        org.junit.Assert.assertEquals(3600L, answerTtl(answer, 0))
    }
}

class BlockPatienceTest {
    @Test fun testPagesArePacedAfterABurst() {
        var now = 0L
        val pacer = TestQueryPacer({ now }, perSecond = 15.0, burst = 40.0)
        org.junit.Assert.assertEquals(40, (1..100).count { pacer.allow() })
        now += 1000
        org.junit.Assert.assertEquals(15, (1..100).count { pacer.allow() })
        now += 60_000
        org.junit.Assert.assertEquals(40, (1..100).count { pacer.allow() })
    }

    @Test fun recoveryWaitsLongerOnlyWhileTheEmergencyPathAnswers() {
        val fast = DnsRecoveryBackoff()
        repeat(10) { fast.completed(RecoveryProbeResult.FAILED) }
        org.junit.Assert.assertEquals(4000L, fast.delay())
        val patient = DnsRecoveryBackoff()
        repeat(10) { patient.completed(RecoveryProbeResult.FAILED, patient = true) }
        org.junit.Assert.assertEquals(15_000L, patient.delay())
        patient.completed(RecoveryProbeResult.OK)
        org.junit.Assert.assertEquals(1000L, patient.delay())
    }

    @Test fun carryingNeedsARecentEmergencyAnswer() {
        var now = 0L
        val state = DohFallbackState({ now })
        state.dotFailed()
        org.junit.Assert.assertFalse(state.carrying())
        state.answered()
        org.junit.Assert.assertTrue(state.carrying())
        now += 16_000
        org.junit.Assert.assertFalse("no recent emergency answer: recover fast", state.carrying())
        state.answered(); state.dotWorks()
        org.junit.Assert.assertFalse(state.carrying())
    }
}

class WarmUpGateTest {
    @Test fun oneWarmUpAtATimeAndAtMostEveryTenSeconds() {
        var now = 0L
        val gate = WarmUpGate({ now })
        org.junit.Assert.assertTrue(gate.tryStart())
        org.junit.Assert.assertFalse("already running", gate.tryStart())
        gate.done()
        now += 5_000
        org.junit.Assert.assertFalse("too soon", gate.tryStart())
        now += 5_000
        org.junit.Assert.assertTrue(gate.tryStart())
        org.junit.Assert.assertTrue(WARM_UP_BUDGET_MS > DOH_REQUEST_BUDGET_MS)
    }

    @Test fun testFloodsCannotPushRealEventsOutOfTheReport() {
        val ledger = DiagnosisLedger(0, 3_600_000, 0)
        repeat(5000) { ledger.detail(1, "DoT", "local-dns", "TEST_PAUSED", 0) }
        ledger.detail(2, "DoT", "ipv4-tcp", "DOWNLOAD_IO", null)
        val snap = ledger.snapshot(3)
        org.junit.Assert.assertEquals(0L, snap.dropped)
        org.junit.Assert.assertEquals(5000L, snap.details["DoT:local-dns:TEST_PAUSED"])
    }
}
