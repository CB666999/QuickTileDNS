package cc.skysparkle.sparkledns

import java.io.IOException
import java.net.Socket
import java.net.UnknownHostException
import org.junit.Assert.*
import org.junit.Test

class TransportPolicyTest {
    @Test fun bootstrapNeverUsesSystemDns() {
        for (ips in listOf(emptyList(), listOf("localhost", "::1", "256.0.0.1"))) {
            assertThrows(UnknownHostException::class.java) { BootstrapDns(ips).lookup("localhost") }
        }
        assertEquals(listOf("45.90.28.0", "45.90.30.0"),
            BootstrapDns(listOf("45.90.28.0", "45.90.30.0")).lookup("dns.nextdns.io").map { it.hostAddress })
    }

    @Test fun automaticBootstrapAsksOnlyExpectedHttpsHostnameAndReturnsIpv4() {
        val requested = mutableListOf<String>()
        val dns = BootstrapDns(emptyList(), expectedHost = "resolver.example", encryptedLookup = { host ->
            requested += host
            listOf(
                java.net.InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, 1)),
                java.net.InetAddress.getByAddress(ByteArray(16).apply { this[0] = 0x20 }),
                java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            )
        })
        assertEquals(listOf("192.0.2.1"), dns.lookup("resolver.example").map { it.hostAddress })
        assertThrows(UnknownHostException::class.java) { dns.lookup("other.example") }
        assertEquals(listOf("resolver.example"), requested)
    }

    @Test fun automaticBootstrapFailureIsClosedAndKnownHostsNeedNoLookup() {
        val failing = BootstrapDns(emptyList(), "resolver.example") { throw IOException("offline") }
        assertThrows(UnknownHostException::class.java) { failing.lookup("resolver.example") }
        val empty = BootstrapDns(emptyList(), "resolver.example") { emptyList() }
        assertThrows(UnknownHostException::class.java) { empty.lookup("resolver.example") }
        val invalidLegacy = BootstrapDns(listOf("bad"), "resolver.example") { error("must not use a fallback") }
        assertThrows(UnknownHostException::class.java) { invalidLegacy.lookup("resolver.example") }
        val known = BootstrapDns(ResolverCatalog.knownHttpsBootstrap("dns.nextdns.io"), "dns.nextdns.io") {
            error("known host should not need a resolver lookup")
        }
        assertEquals(listOf("45.90.28.0", "45.90.30.0"), known.lookup("dns.nextdns.io").map { it.hostAddress })
    }

    @Test fun protectionMustSucceedBeforeConnect() {
        lateinit var rejected: Socket
        val factory = ProtectedSocketFactory {
            rejected = it
            assertTrue(it.isBound)
            assertFalse(it.isConnected)
            false
        }
        assertThrows(IOException::class.java) { factory.createSocket() }
        assertTrue(rejected.isClosed)
        assertThrows(IOException::class.java) { factory.createSocket("localhost", 443) }
    }

    @Test fun descriptorIsReadyBeforeProtectionWithoutContactingAnUpstream() {
        var calls = 0
        val factory = ProtectedSocketFactory {
            calls++
            assertTrue(it.isBound)
            assertTrue(it.localPort > 0)
            assertFalse(it.isConnected)
            true
        }
        factory.createSocket().use {
            assertFalse(it.isConnected)
            assertEquals(1, calls)
        }
    }
}
