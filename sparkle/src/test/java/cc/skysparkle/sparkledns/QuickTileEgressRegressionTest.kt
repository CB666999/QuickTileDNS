package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class QuickTileEgressRegressionTest {
    @Test fun diagnosticLabelsMatchOnlyServiceDomainsWithoutStoringHostnames() {
        assertEquals("CHATGPT", diagnosisServiceGroup("private-subdomain.chatgpt.com"))
        assertEquals("STATIC", diagnosisServiceGroup("cdn.oaistatic.com"))
        assertEquals("CHALLENGE", diagnosisServiceGroup("challenges.cloudflare.com"))
        assertNull(diagnosisServiceGroup("notchatgpt.com"))
        assertNull(diagnosisServiceGroup("chatgpt.com.example.org"))
    }

    @Test fun fragmentedClientHelloAllowsChatGptButStillBlocksKnownEncryptedDns() {
        fun decision(host: String): TlsHelloGate.Decision {
            val engine = javax.net.ssl.SSLContext.getDefault().createSSLEngine(host, 443)
            engine.useClientMode = true
            engine.sslParameters = engine.sslParameters.apply {
                serverNames = listOf(javax.net.ssl.SNIHostName(host))
            }
            engine.beginHandshake()
            val out = java.nio.ByteBuffer.allocate(engine.session.packetBufferSize)
            engine.wrap(java.nio.ByteBuffer.allocate(0), out)
            assertTrue(out.position() > 5)
            val gate = TlsHelloGate()
            var result = TlsHelloGate.Decision.WAIT
            val bytes = out.array().copyOf(out.position())
            for (offset in bytes.indices step 17) {
                result = gate.accept(bytes.copyOfRange(offset, minOf(offset + 17, bytes.size)))
            }
            return result
        }
        assertEquals(TlsHelloGate.Decision.ALLOW, decision("chatgpt.com"))
        assertEquals(TlsHelloGate.Decision.ALLOW, decision("cdn.oaistatic.com"))
        assertEquals(TlsHelloGate.Decision.BLOCK, decision("dns.google"))
    }

    @Test fun rejectedQuicGetsLocalIcmpWithoutRelaxingDnsEgress() {
        val client = 0x0a6fde01
        val remote = 0xcb007109.toInt()
        val udp = UdpPacket(remote, client, 443, 32123, byteArrayOf())
        val wire = Packet.buildReply(udp, ByteArray(1200))
        val parsed = requireNotNull(Packet.parseUdp(wire, wire.size))
        assertEquals(443, parsed.dstPort)
        assertTrue(DnsEgressPolicy.blockUdp(parsed.dstIp, parsed.dstPort))
        assertFalse(DnsEgressPolicy.blockTcp(parsed.dstIp, 443))
        assertTrue(DnsEgressPolicy.blockTcp(parsed.dstIp, 853))
        val icmp = requireNotNull(Packet.udpPortUnreachable(wire, wire.size))
        assertEquals(56, icmp.size)
        assertEquals(remote, i32(icmp, 12))
        assertEquals(client, i32(icmp, 16))
        assertEquals(1, icmp[9].toInt())
        assertEquals(3, icmp[20].toInt())
        assertEquals(3, icmp[21].toInt())
        assertArrayEquals(wire.copyOf(28), icmp.copyOfRange(28, 56))
        fun checksumValid(start: Int, end: Int): Boolean {
            var sum = (start until end step 2).sumOf { u16(icmp, it) }
            while (sum > 65535) sum = (sum and 65535) + (sum ushr 16)
            return sum == 65535
        }
        assertTrue(checksumValid(0, 20))
        assertTrue(checksumValid(20, icmp.size))
        assertNull(Packet.udpPortUnreachable(wire, 27))
    }
}
