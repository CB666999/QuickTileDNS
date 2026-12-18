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
