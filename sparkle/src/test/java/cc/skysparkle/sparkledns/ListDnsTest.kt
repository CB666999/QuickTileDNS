package cc.skysparkle.sparkledns

import java.net.UnknownHostException
import org.junit.Assert.*
import org.junit.Test

class ListDnsTest {
    private val request = DnsMessage.buildQuery("lists.example.org")
    private val reply = request.copyOf().apply {
        this[2] = 0x81.toByte()
        put16(this, 6, 1)
    } + byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4)

    @Test fun resolvesOnlyIpv4FromTheMatchingAnswer() {
        assertEquals("1.2.3.4", listAddresses(request, reply).single().hostAddress)
        for (invalid in listOf(
            reply.copyOf(reply.size - 1),
            reply.copyOf().apply { put16(this, 6, 0) },
            reply.copyOf().apply { this[13] = 98 },
            reply.copyOf().apply { this[2] = 0x83.toByte() },
            reply.copyOf().apply { put16(this, size - 14, 28) },
            requireNotNull(DnsMessage.servfail(request))
        )) {
            assertThrows(UnknownHostException::class.java) { listAddresses(request, invalid) }
        }
    }
}
