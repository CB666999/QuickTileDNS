package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class DdnsTest {
    private val duck = DdnsProvider.DUCKDNS
    private val dyn = DdnsProvider.DYNDNS2
    private val sample = "00000000-0000-0000-0000-000000000000"

    @Test fun duckDnsUsesOnlyItsHttpsEndpointWithAutomaticIpv4() {
        val target = DdnsTarget.parse(duck, " My-device.DUCKDNS.org. ", "https://other.invalid/nic/update", "ignored")
        assertEquals(target, DdnsTarget.parse(duck, "my-device"))
        val request = target.request(sample)
        assertTrue(request.url.isHttps)
        assertEquals("www.duckdns.org", request.url.host)
        assertEquals("/update", request.url.encodedPath)
        assertEquals(setOf("domains", "token", "verbose", "ip"), request.url.queryParameterNames)
        assertEquals("", request.url.queryParameter("ip"))
        assertEquals(sample, request.url.queryParameter("token"))
        assertEquals("my-device", request.url.queryParameter("domains"))
        assertNull(request.header("Authorization"))
        assertFalse(target.validSecret("unsafe&domains=second"))
    }

    @Test fun oneDuckDnsSubdomainOnly() {
        for (invalid in listOf("", "bad.name", "a,b", "x&y", "x/evil", "-name", "a".repeat(64),
            "http://example.duckdns.org", "host.duckdns.org.example", "a.b.duckdns.org")) {
            assertTrue(invalid, runCatching { DdnsTarget.parse(duck, invalid) }.isFailure)
        }
    }

    @Test fun dynDns2CredentialsStayOutOfUrl() {
        val target = DdnsTarget.parse(dyn, "home.example", "https://api.example/nic/update", "test-user")
        val request = target.request("dummy-password")
        assertEquals("https://api.example/nic/update?hostname=home.example", request.url.toString())
        assertTrue(request.header("Authorization")!!.startsWith("Basic "))
        assertFalse(request.url.toString().contains("dummy-password"))
    }

    @Test fun rejectUntrustedEndpointShapes() {
        for (url in listOf("http://server.example/update", "https://user@server.example/update",
            "https://server.example:8000/update", "https://server.example/update?token=wrong",
            "https://server.example/update#part", "https://127.0.0.1/update", "https://[::1]/update",
            "https://localhost/update", "https://server.example")) {
            assertTrue(url, runCatching { DdnsTarget.parse(dyn, "my.example", url, "test") }.isFailure)
        }
    }

    @Test fun aSuccessfulHttpStatusAloneIsNotSuccess() {
        assertEquals(DdnsOutcome.UNCHANGED, ddnsAnswer(duck, 200, "OK\r\n192.0.2.1\r\n\r\nNOCHANGE\n"))
        assertEquals(DdnsOutcome.UPDATED, ddnsAnswer(duck, 200, "OK\n192.0.2.1\n\nUPDATED"))
        assertEquals(DdnsOutcome.REJECTED, ddnsAnswer(duck, 200, "KO"))
        assertEquals(DdnsOutcome.UPDATED, ddnsAnswer(dyn, 200, "good 192.0.2.2"))
        assertEquals(DdnsOutcome.UNCHANGED, ddnsAnswer(dyn, 200, "nochg 192.0.2.2"))
        assertEquals(DdnsOutcome.REJECTED, ddnsAnswer(dyn, 200, "badauth"))
        for (provider in DdnsProvider.entries) {
            assertEquals(DdnsOutcome.RETRY, ddnsAnswer(provider, 200, "<html>error</html>"))
            assertEquals(DdnsOutcome.RETRY, ddnsAnswer(provider, 302, "OK"))
            assertEquals(DdnsOutcome.RETRY, ddnsAnswer(provider, 503, "OK"))
            assertEquals(DdnsOutcome.REJECTED, ddnsAnswer(provider, 401, ""))
        }
    }
}
