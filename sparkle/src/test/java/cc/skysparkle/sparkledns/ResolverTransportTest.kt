package cc.skysparkle.sparkledns

import java.io.IOException
import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

class ResolverTransportTest {
    @Test fun unknownHostUsesOnlyItsOwnDotEndpoint() {
        val server = requireNotNull(ResolverCatalog.automatic("Dns.Example."))
        assertTrue(server.isDot)
        assertEquals("tls://dns.example:853", server.url)
        assertFalse(server.copy(url = "tls://other.example:853").isDot)
        for (bad in listOf("", "http://dns.example", "example..org", "dns.example:53", "1.1.1.1"))
            assertNull(ResolverCatalog.automatic(bad))
    }

    @Test fun noBootstrapOrSocketPermissionMeansNoQuery() {
        val packet = DnsMessage.buildQuery("client.invalid")
        var protected = 0
        val client = DotTransport("resolver.example", { protected++; false }, { emptyList() })
        assertThrows(IOException::class.java) { client.query(packet) }
        assertEquals(0, protected)
        val denied = DotTransport("resolver.example", {
            assertFalse(it.isConnected)
            protected++
            false
        }, { listOf(InetAddress.getByAddress(byteArrayOf(127,0,0,1))) })
        assertThrows(IOException::class.java) { denied.query(packet) }
        denied.shutdown()
        assertThrows(IOException::class.java) { denied.query(packet) }
        assertEquals(1, protected)
    }

    @Test fun historicalEntriesKeepProviderAndProtocol() {
        QueryLog.enableRecording(true)
        try {
            val question = DnsMessage.Question("example.org", 1)
            QueryLog.record(question, QueryStatus.OK, 5, -1, 0, "Quad9", "DoH")
            QueryLog.record(question, QueryStatus.OK, 5, -1, 0, "dns.example", "DoT")
            assertEquals(listOf("dns.example", "Quad9"), QueryLog.snapshot().take(2).map { it.resolver })
            assertEquals(listOf("DoT", "DoH"), QueryLog.snapshot().take(2).map { it.protocol })
        } finally { QueryLog.enableRecording(false) }
    }
}
