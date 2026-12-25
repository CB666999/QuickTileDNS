package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class FullTunnelPolicyTest {
    private val source = 0x0a6fde01
    private val google = 0x08080808
    private val ordinary = 0x01020304

    @Test fun egressPolicy() {
        for (port in listOf(53, 853, 443)) {
            assertEquals(port != 53, DnsEgressPolicy.blockTcp(google, port))
            assertEquals(port != 53, DnsEgressPolicy.blockUdp(google, port))
        }
        assertTrue(DnsEgressPolicy.blockTcp(ordinary, 853))
        assertTrue(DnsEgressPolicy.blockUdp(ordinary, 853))
        assertTrue(DnsEgressPolicy.blockUdp(ordinary, 443))
        assertFalse(DnsEgressPolicy.blockTcp(ordinary, 443))
        assertFalse(DnsEgressPolicy.blockUdp(ordinary, 123))
        assertTrue(DnsEgressPolicy.blockHost("Mozilla.Cloudflare-Dns.COM."))
        assertFalse(DnsEgressPolicy.blockHost("notdns.google.example"))
    }

    private fun bytes(block: DataOutputStream.() -> Unit): ByteArray =
        ByteArrayOutputStream().let { out -> DataOutputStream(out).use { block(it) }; out.toByteArray() }
    private fun handshake(host: String): ByteArray {
        val name = host.toByteArray(Charsets.US_ASCII)
        val sni = bytes { writeShort(name.size + 3); writeByte(0); writeShort(name.size); write(name) }
        val extensions = bytes { writeShort(0); writeShort(sni.size); write(sni) }
        val body = bytes {
            writeShort(0x0303); write(ByteArray(32)); writeByte(0)
            writeShort(2); writeShort(0x1301); writeByte(1); writeByte(0)
            writeShort(extensions.size); write(extensions)
        }
        return bytes { writeByte(1); writeByte(0); writeShort(body.size); write(body) }
    }
    private fun record(data: ByteArray) = bytes { writeByte(22); writeShort(0x0301); writeShort(data.size); write(data) }

    @Test fun clientHelloAcrossTcpAndTlsRecords() {
        val hello = handshake("dns.google")
        val wire = record(hello.copyOfRange(0, 10)) + record(hello.copyOfRange(10, hello.size))
        val gate = TlsHelloGate()
        wire.dropLast(1).forEach { assertEquals(TlsHelloGate.Decision.WAIT, gate.accept(byteArrayOf(it))) }
        assertEquals(TlsHelloGate.Decision.BLOCK, gate.accept(byteArrayOf(wire.last())))
        assertEquals(TlsHelloGate.Decision.ALLOW, TlsHelloGate().accept(record(handshake("example.org"))))
        assertEquals(TlsHelloGate.Decision.BLOCK, TlsHelloGate().accept(record(byteArrayOf(1, 0, 0, 1, 0))))
    }

    @Test fun externalTcpDnsStaysLocalEvenWithSplitFrames() {
        val emitted = LinkedBlockingQueue<Ipv4TcpPacket>()
        val queries = LinkedBlockingQueue<ByteArray>()
        val forwarder = Ipv4TcpForwarder({ error("TCP/53 must never open an upstream socket") },
            { bytes -> emitted.add(requireNotNull(Ipv4TcpPacket.parse(bytes, bytes.size))) },
            resolveDns = { _, query -> queries.add(query); DnsMessage.errorReply(query, DnsMessage.RCODE_NXDOMAIN) })
        fun packet(seq: Int, ack: Int, flags: Int, data: ByteArray = byteArrayOf()) =
            Ipv4TcpPacket(source, google, 40000, 53, seq, ack, flags, 16384, data)
        fun next(): Ipv4TcpPacket = requireNotNull(emitted.poll(5, TimeUnit.SECONDS))
        forwarder.use {
            it.forward(packet(100, 0, Ipv4TcpPacket.SYN))
            val syn = next()
            assertEquals(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK, syn.flags)
            assertEquals(101, syn.ack)
            val serverSeq = syn.seq + 1
            it.forward(packet(101, serverSeq, Ipv4TcpPacket.ACK))
            val query = DnsMessage.buildQuery("blocked.example.org")
            val framed = bytes { writeShort(query.size); write(query) }
            it.forward(packet(101, serverSeq, Ipv4TcpPacket.ACK, framed.copyOfRange(0, 1)))
            assertEquals(102, next().ack)
            // TCP/53 remains a local stream even if every physical network disappears.
            it.networkLost(PhysicalPathLoss.ALL)
            it.forward(packet(102, serverSeq, Ipv4TcpPacket.ACK, framed.copyOfRange(1, framed.size)))
            assertEquals(101 + framed.size, next().ack)
            assertArrayEquals(query, queries.poll(5, TimeUnit.SECONDS))
            val response = next()
            val n = u16(response.payload, 0)
            assertEquals(n, response.payload.size - 2)
            assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(response.payload.copyOfRange(2, n + 2)))
            it.forward(packet(101 + framed.size, response.seq + response.payload.size, Ipv4TcpPacket.ACK))
        }
    }

    @Test fun ordinaryTcpEchoUsesProtectedSocketWithoutDnsResolver() {
        val loopback = java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val emitted = LinkedBlockingQueue<Ipv4TcpPacket>()
        val exchange = byteArrayOf(13, 37, 42, 99)
        val serverResult = java.util.concurrent.CompletableFuture<ByteArray>()
        java.net.ServerSocket(0, 1, loopback).use { server ->
            server.soTimeout = 5000
            val responder = Thread {
                try {
                    server.accept().use { socket ->
                        socket.soTimeout = 5000
                        val received = ByteArray(exchange.size)
                        java.io.DataInputStream(socket.getInputStream()).readFully(received)
                        socket.getOutputStream().write(received)
                        socket.getOutputStream().flush()
                        serverResult.complete(received)
                    }
                } catch (e: Exception) { serverResult.completeExceptionally(e) }
            }.apply { isDaemon = true; start() }
            val protected = java.util.concurrent.atomic.AtomicBoolean(false)
            Ipv4TcpForwarder(
                { socket -> protected.set(!socket.isConnected && socket.isBound); protected.get() },
                { wire -> emitted.add(requireNotNull(Ipv4TcpPacket.parse(wire, wire.size))) },
                resolveDns = { _, _ -> error("Ordinary TCP must not use DNS resolver") },
            ).use { fwd ->
                fun client(seq: Int, ack: Int, flags: Int, payload: ByteArray = byteArrayOf()) =
                    Ipv4TcpPacket(source, 0x7f000001, 40001, server.localPort, seq, ack, flags, 16384, payload)
                fun next() = requireNotNull(emitted.poll(5, TimeUnit.SECONDS))
                fwd.forward(client(200, 0, Ipv4TcpPacket.SYN))
                val syn = next()
                assertEquals(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK, syn.flags)
                assertTrue(protected.get())
                fwd.forward(client(201, syn.seq + 1, Ipv4TcpPacket.ACK))
                fwd.forward(client(201, syn.seq + 1, Ipv4TcpPacket.ACK, exchange))
                // Independent download can race the standalone ACK. Accept
                // either valid ordering, but never a duplicate/corrupt reply.
                val first = next()
                val echoed = if (first.payload.isNotEmpty()) first else {
                    assertEquals(201 + exchange.size, first.ack)
                    next()
                }
                assertArrayEquals(exchange, echoed.payload)
                fwd.forward(client(201 + exchange.size, echoed.seq + echoed.payload.size, Ipv4TcpPacket.ACK))
                assertArrayEquals(exchange, serverResult.get(5, TimeUnit.SECONDS))
            }
            responder.join(1000)
        }
    }

    @Test fun uploadContinuesWhileDownloadAckIsWithheld() {
        val loopback = java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val emitted = LinkedBlockingQueue<Ipv4TcpPacket>()
        val upload = java.util.concurrent.CompletableFuture<Int>()
        java.net.ServerSocket(0, 1, loopback).use { server ->
            server.soTimeout = 5000
            Thread {
                try {
                    server.accept().use { socket ->
                        socket.soTimeout = 5000
                        socket.getOutputStream().write(byteArrayOf(42))
                        socket.getOutputStream().flush()
                        upload.complete(socket.getInputStream().read())
                    }
                } catch (e: Exception) { upload.completeExceptionally(e) }
            }.apply { isDaemon = true; start() }
            Ipv4TcpForwarder({ true },
                { wire -> emitted.add(requireNotNull(Ipv4TcpPacket.parse(wire, wire.size))) },
                resolveDns = { _, _ -> error("not DNS") }).use { fwd ->
                fun client(seq: Int, ack: Int, flags: Int, payload: ByteArray = byteArrayOf()) =
                    Ipv4TcpPacket(source, 0x7f000001, 40004, server.localPort, seq, ack, flags, 16384, payload)
                fun next() = requireNotNull(emitted.poll(5, TimeUnit.SECONDS))
                fwd.forward(client(300, 0, Ipv4TcpPacket.SYN))
                val syn = next()
                assertEquals(Ipv4TcpPacket.SYN or Ipv4TcpPacket.ACK, syn.flags)
                fwd.forward(client(301, syn.seq + 1, Ipv4TcpPacket.ACK))
                val download = next()
                assertArrayEquals(byteArrayOf(42), download.payload)
                // Deliberately do not acknowledge the downloaded byte. The
                // old single-worker proxy blocked the upload for six retries.
                fwd.forward(client(301, syn.seq + 1, Ipv4TcpPacket.ACK, byteArrayOf(77)))
                assertEquals(77, upload.get(2, TimeUnit.SECONDS).toInt())
                fwd.forward(client(302, download.seq + 1, Ipv4TcpPacket.ACK))
            }
        }
    }

    @Test fun ordinaryUdpEchoUsesProtectedSocket() {
        val loopback = java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val emitted = LinkedBlockingQueue<ByteArray>()
        val protected = java.util.concurrent.atomic.AtomicBoolean(false)
        val data = byteArrayOf(1, 23, 45, 67, 89)
        java.net.DatagramSocket(java.net.InetSocketAddress(loopback, 0)).use { server ->
            server.soTimeout = 5000
            Ipv4UdpForwarder(
                { socket -> protected.set(!socket.isConnected && socket.isBound); protected.get() },
                { emitted.add(it) },
            ).use { fwd ->
                fwd.forward(UdpPacket(source, 0x7f000001, 40002, server.localPort, data))
                val received = java.net.DatagramPacket(ByteArray(64), 64)
                server.receive(received)
                assertTrue(protected.get())
                assertArrayEquals(data, received.data.copyOf(received.length))
                server.send(java.net.DatagramPacket(data, data.size, received.address, received.port))
                val wire = requireNotNull(emitted.poll(5, TimeUnit.SECONDS))
                val reply = requireNotNull(Packet.parseUdp(wire, wire.size))
                assertEquals(0x7f000001, reply.srcIp)
                assertEquals(source, reply.dstIp)
                assertEquals(server.localPort, reply.srcPort)
                assertEquals(40002, reply.dstPort)
                assertArrayEquals(data, reply.payload)
            }
        }
    }

    @Test fun protectionFailureDoesNotReachExternalUdp() {
        val loopback = java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val attempt = java.util.concurrent.atomic.AtomicBoolean(false)
        java.net.DatagramSocket(java.net.InetSocketAddress(loopback, 0)).use { server ->
            server.soTimeout = 250
            Ipv4UdpForwarder({ attempt.set(true); false }, { error("No reply permitted") }).use { fwd ->
                fwd.forward(UdpPacket(source, 0x7f000001, 40003, server.localPort, byteArrayOf(1)))
                assertThrows(java.net.SocketTimeoutException::class.java) {
                    server.receive(java.net.DatagramPacket(ByteArray(16), 16))
                }
                assertTrue(attempt.get())
            }
        }
    }

    @Test fun tcpPacketChecksumsAndUdpLengthValidation() {
        val p = Ipv4TcpPacket(source, ordinary, 40000, 443, 5, 6, Ipv4TcpPacket.ACK, 16384, byteArrayOf())
        val wire = p.reply(6, 5, Ipv4TcpPacket.ACK, byteArrayOf(1, 2, 3))
        val reply = requireNotNull(Ipv4TcpPacket.parse(wire, wire.size))
        assertEquals(ordinary, reply.src)
        assertEquals(source, reply.dst)
        assertEquals(0xffff, onesSum(wire.copyOfRange(0, 20)))
        val tcp = wire.copyOfRange(20, wire.size)
        val pseudo = wire.copyOfRange(12, 20) + byteArrayOf(0, 6, 0, tcp.size.toByte())
        assertEquals(0xffff, onesSum(pseudo, tcp))
        val udp = ipv4Udp(byteArrayOf(10, 0, 0, 1), byteArrayOf(1, 2, 3, 4), 40000, 123, byteArrayOf(1))
        assertNotNull(Packet.parseUdp(udp, udp.size))
        put16(udp, 24, 1000)
        assertNull(Packet.parseUdp(udp, udp.size))
    }
}
