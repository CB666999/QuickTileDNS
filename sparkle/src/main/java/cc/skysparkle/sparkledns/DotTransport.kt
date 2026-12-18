package cc.skysparkle.sparkledns

import android.content.Context
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** RFC 7858. One outstanding request per TLS connection, never retry via plain DNS. */
internal class DotTransport(
    private val host: String,
    private val protect: (Socket) -> Boolean,
    private val addresses: () -> List<InetAddress>,
    private val port: Int = 853
) : Transport {
    override val lastProtocol = "DoT"
    @Volatile private var closed = false
    @Volatile private var socket: Socket? = null
    private var next = 0

    private fun connect(): SSLSocket {
        val ips = addresses()
        if (closed || ips.isEmpty()) throw IOException("No DoT bootstrap")
        val raw = ProtectedSocketFactory(protect).createSocket()
        socket = raw
        if (closed) throw IOException("Closed")
        raw.soTimeout = 5000
        raw.connect(InetSocketAddress(ips[next++ % ips.size], port), 5000)
        val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
            .createSocket(raw, host, port, true) as SSLSocket
        tls.sslParameters = tls.sslParameters.apply {
            endpointIdentificationAlgorithm = "HTTPS"
            serverNames = listOf(SNIHostName(host))
        }
        tls.startHandshake()
        socket = tls
        if (closed) throw IOException("Closed")
        return tls
    }

    @Synchronized override fun query(message: ByteArray): ByteArray {
        if (closed || message.size !in 12..65535) throw IOException("Invalid DoT request")
        try {
            val tls = socket as? SSLSocket ?: connect()
            val out = DataOutputStream(tls.outputStream)
            out.writeShort(message.size)
            out.write(message)
            out.flush()
            val input = DataInputStream(tls.inputStream)
            val length = input.readUnsignedShort()
            if (length < 12) throw IOException("Short DoT response")
            val answer = ByteArray(length)
            input.readFully(answer)
            if (u16(answer, 0) != u16(message, 0) || !DnsMessage.isResponse(answer) ||
                DnsMessage.question(answer) != DnsMessage.question(message)) throw IOException("Unexpected DoT response")
            return answer
        } catch (e: Exception) {
            disconnect()
            throw e
        }
    }

    private fun disconnect() {
        try { socket?.close() } catch (_: IOException) { /* Already lost. */ }
        socket = null
    }

    override fun shutdown() {
        closed = true
        disconnect()
    }
}

// Only the resolver's hostname reaches the bootstrap service. A failed
// bootstrap cannot send the original DNS request to another resolver.
internal fun bootstrapResolver(context: Context, host: String, protect: (Socket) -> Boolean): List<InetAddress> {
    val bootstrap = DohClient(context, requireNotNull(ResolverCatalog.standard("dns.quad9.net")), protect)
    return try {
        val request = DnsMessage.buildQuery(host)
        listAddresses(request, bootstrap.query(request))
    } finally {
        bootstrap.shutdown()
    }
}
