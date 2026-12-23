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
}
