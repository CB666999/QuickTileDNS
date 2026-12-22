package cc.skysparkle.sparkledns

import java.io.ByteArrayOutputStream
import kotlin.random.Random

// IPv4 addresses are kept as plain numbers, so parsing a query allocates only its payload
class UdpPacket(
    val srcIp: Int,
    val dstIp: Int,
    val srcPort: Int,
    val dstPort: Int,
    val payload: ByteArray,
)

object Packet {

    // IPv4 total length is 16 bits: 65535 minus the 20-byte IP and 8-byte UDP headers
    const val MAX_UDP_PAYLOAD = 65507

    // DNS and ordinary UDP share the same validated IPv4 decoder.
    fun parseDnsQuery(buf: ByteArray, len: Int): UdpPacket? =
        parseUdp(buf, len)?.takeIf { it.dstPort == 53 && it.payload.isNotEmpty() }

    fun parseUdp(buf: ByteArray, len: Int): UdpPacket? {
        val ihl = ipv4HeaderLength(buf, len, 17) ?: return null
        val total = u16(buf, 2)
        if (total < ihl + 8) return null
        val udpLength = u16(buf, ihl + 4)
        if (udpLength < 8 || udpLength != total - ihl) return null
        return UdpPacket(i32(buf, 12), i32(buf, 16), u16(buf, ihl),
            u16(buf, ihl + 2), buf.copyOfRange(ihl + 8, total))
    }

    // Reject IPv6, fragments, truncated packets and inconsistent lengths before forwarding.
    internal fun ipv4HeaderLength(buf: ByteArray, len: Int, protocol: Int): Int? {
        if (len < 20 || len > buf.size || (buf[0].toInt() and 0xF0) != 0x40) return null
        val ihl = (buf[0].toInt() and 15) * 4
        val total = u16(buf, 2)
        if (ihl < 20 || total < ihl || total > len || (buf[9].toInt() and 255) != protocol) return null
        if ((u16(buf, 6) and 0x3FFF) != 0) return null
        return ihl
    }

    fun buildReply(query: UdpPacket, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val total = 20 + udpLen
        val p = ByteArray(total)

        p[0] = 0x45
        put16(p, 2, total)
        p[6] = 0x40 // don't fragment
        p[8] = 64
        p[9] = 17
        put32(p, 12, query.dstIp)
        put32(p, 16, query.srcIp)
        put16(p, 10, checksum(p, 0, 20, 0))

        put16(p, 20, query.dstPort)
        put16(p, 22, query.srcPort)
        put16(p, 24, udpLen)
        payload.copyInto(p, 28)

        val pseudo = sum16(p, 12, 8) + 17 + udpLen
        val udpSum = checksum(p, 20, udpLen, pseudo)
        put16(p, 26, if (udpSum == 0) 0xFFFF else udpSum)
        return p
    }

    // Tell the local UDP socket that a prohibited egress path is unavailable.
    // The ICMP packet exists only inside the TUN; no forbidden datagram is sent.
    internal fun udpPortUnreachable(original: ByteArray, length: Int): ByteArray? {
        val ihl = ipv4HeaderLength(original, length, 17) ?: return null
        if (u16(original, 2) < ihl + 8) return null
        val dst = i32(original, 16)
        val firstOctet = dst ushr 24
        if (firstOctet == 0 || firstOctet >= 224) return null
        val quote = ihl + 8
        val reply = ByteArray(28 + quote)
        reply[0] = 0x45
        put16(reply, 2, reply.size)
        reply[8] = 64
        reply[9] = 1 // ICMP
        put32(reply, 12, dst)
        put32(reply, 16, i32(original, 12))
        put16(reply, 10, checksum(reply, 0, 20, 0))
        reply[20] = 3 // Destination unreachable
        reply[21] = 3 // Port unreachable
        original.copyInto(reply, 28, 0, quote)
        put16(reply, 22, checksum(reply, 20, reply.size - 20, 0))
        return reply
    }

    private fun sum16(b: ByteArray, off: Int, len: Int): Long {
        var sum = 0L
        var i = off
        val end = off + len
        while (i + 1 < end) {
            sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (b[i].toInt() and 0xFF) shl 8
        return sum
    }

    private fun checksum(b: ByteArray, off: Int, len: Int, initial: Long): Int {
        var sum = initial + sum16(b, off, len)
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }
}

object DnsMessage {

    fun buildQuery(name: String, type: Int = 1): ByteArray {
        val out = ByteArrayOutputStream()
        val id = Random.nextInt(0x10000)
        out.write(id shr 8); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00) // recursion desired
        out.write(0x00); out.write(0x01) // one question
        repeat(6) { out.write(0) }
        name.trimEnd('.').split('.').forEach { label ->
            val bytes = label.toByteArray()
            out.write(bytes.size)
            out.write(bytes, 0, bytes.size)
        }
        out.write(0)
        out.write(type shr 8); out.write(type and 0xFF)
        out.write(0x00); out.write(0x01) // class IN
        return out.toByteArray()
    }

    fun rcode(message: ByteArray): Int = if (message.size >= 4) message[3].toInt() and 0x0F else -1

    fun isResponse(message: ByteArray): Boolean = message.size >= 12 && (message[2].toInt() and 0x80) != 0

    // Copies the transaction ID of the query, so the client always matches the answer
    fun withId(response: ByteArray, query: ByteArray): ByteArray {
        if (response.size < 2 || query.size < 2) return response
        if (response[0] == query[0] && response[1] == query[1]) return response
        val out = response.copyOf()
        out[0] = query[0]
        out[1] = query[1]
        return out
    }

    // SERVFAIL lets the system resolver fail fast instead of waiting for a timeout
    const val RCODE_SERVFAIL = 2
    const val RCODE_NXDOMAIN = 3

    data class Question(val name: String, val type: Int)

    fun question(msg: ByteArray): Question? {
        if (msg.size < 12 || u16(msg, 4) < 1) return null
        // Sized up front, so the builder does not grow: a valid name has at most 253 characters,
        // and never more than the message has bytes after the header
        val name = StringBuilder(minOf(msg.size - 12, 253))
        var p = 12
        while (true) {
            if (p >= msg.size) return null
            val len = msg[p].toInt() and 0xFF
            if (len == 0) { p++; break }
            if ((len and 0xC0) != 0 || p + 1 + len > msg.size) return null
            if (name.isNotEmpty()) name.append('.')
            for (i in p + 1..p + len) name.append((msg[i].toInt() and 0xFF).toChar().lowercaseChar())
            p += len + 1
        }
        if (p + 2 > msg.size) return null
        return Question(name.toString(), u16(msg, p))
    }

    // The positions are persisted as mask bits. Append new entries only.
    fun filterTypes(): List<Int> = listOf(1, 28, 65, 64, 2, 5, 6, 12, 15, 16, 33, 35, 39, 43, 46, 47, 48, 52, 257, 255)

    fun typeName(type: Int): String = when (type) {
        1 -> "A"; 2 -> "NS"; 5 -> "CNAME"; 6 -> "SOA"; 12 -> "PTR"; 15 -> "MX"; 16 -> "TXT"
        28 -> "AAAA"; 33 -> "SRV"; 64 -> "SVCB"; 65 -> "HTTPS"
        35 -> "NAPTR"; 39 -> "DNAME"; 43 -> "DS"; 46 -> "RRSIG"; 47 -> "NSEC"
        48 -> "DNSKEY"; 52 -> "TLSA"; 257 -> "CAA"; 255 -> "ANY"
        else -> "TYPE$type"
    }

    // Respect the client's advertised EDNS size. Without EDNS the UDP limit is 512.
    fun udpLimit(query: ByteArray): Int {
        if (query.size < 12 || u16(query, 4) != 1) return 512
        var p = (skipName(query, 12) ?: return 512) + 4
        if (p > query.size || u16(query, 6) != 0 || u16(query, 8) != 0) return 512
        repeat(u16(query, 10)) {
            p = skipName(query, p) ?: return 512
            if (p + 10 > query.size) return 512
            val length = u16(query, p + 8)
            if (p + 10 + length > query.size) return 512
            if (u16(query, p) == 41) return u16(query, p + 2).coerceAtLeast(512)
            p += 10 + length
        }
        return 512
    }

    /** RFC 6891: an empty EDNS0 OPT announces support for EDNS options.
     * EDE is a server response option, not something a client can demand.
     * Only augment an unsigned, simple single-question query; never change DO/CD,
     * existing OPT, TSIG or any EDNS options.
     */
    internal fun withDiagnosticEdns(query: ByteArray): ByteArray {
        if (query.size !in 17..65524 || u16(query, 2) != 0x0100 ||
            u16(query, 4) != 1 || (6..11).any { query[it].toInt() != 0 } ||
            (skipName(query, 12) ?: return query) + 4 != query.size) return query
        val out = query.copyOf(query.size + 11)
        put16(out, 10, 1)
        put16(out, query.size + 1, 41)
        put16(out, query.size + 3, 1232)
        return out
    }

    /** Strip only an appended, terminal OPT from a reply to a non-EDNS query.
     * Never relocate compressed resource records; fail safely if the provider
     * used an unexpected layout or a nonzero extended RCODE.
     */
    internal fun diagnosticReplyForClient(query: ByteArray, response: ByteArray): ByteArray {
        if (withDiagnosticEdns(query) === query || response.size < 12 || u16(response, 10) == 0) return response
        var pos = 12
        repeat(u16(response, 4)) {
            pos = (skipName(response, pos) ?: return response) + 4
            if (pos > response.size) return response
        }
        val ordinary = u16(response, 6) + u16(response, 8)
        val total = ordinary + u16(response, 10)
        repeat(total) { index ->
            val start = pos
            pos = skipName(response, pos) ?: return response
            if (pos + 10 > response.size) return response
            val end = pos + 10 + u16(response, pos + 8)
            if (end > response.size) return response
            if (u16(response, pos) == 41) {
                if (index != total - 1 || index < ordinary || end != response.size ||
                    response[start].toInt() != 0 || response[pos + 4].toInt() != 0)
                    return servfail(query) ?: response
                return response.copyOf(start).apply { put16(this, 10, u16(response, 10) - 1) }
            }
            pos = end
        }
        return response
    }

    fun servfail(query: ByteArray): ByteArray? = errorReply(query, RCODE_SERVFAIL)

    fun errorReply(query: ByteArray, rcode: Int): ByteArray? {
        if (query.size < 12) return null
        var pos = 12
        repeat(u16(query, 4)) {
            pos = skipName(query, pos) ?: return null
            pos += 4
            if (pos > query.size) return null
        }
        val out = query.copyOf(pos)
        out[2] = (out[2].toInt() or 0x80).toByte()
        out[3] = (0x80 or rcode).toByte()
        for (i in 6 until 12) out[i] = 0
        return out
    }
}

internal fun u16(b: ByteArray, off: Int): Int =
    ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

internal fun put16(b: ByteArray, off: Int, value: Int) {
    b[off] = (value shr 8).toByte()
    b[off + 1] = value.toByte()
}

internal fun put32(b: ByteArray, off: Int, value: Int) {
    b[off] = (value ushr 24).toByte()
    b[off + 1] = (value ushr 16).toByte()
    b[off + 2] = (value ushr 8).toByte()
    b[off + 3] = value.toByte()
}

internal fun u32(b: ByteArray, off: Int): Long =
    ((u16(b, off).toLong()) shl 16) or u16(b, off + 2).toLong()

internal fun i32(b: ByteArray, off: Int): Int = (u16(b, off) shl 16) or u16(b, off + 2)

// Returns the offset right after a (possibly compressed) DNS name
internal fun skipName(b: ByteArray, start: Int): Int? {
    var p = start
    while (p < b.size) {
        val len = b[p].toInt() and 0xFF
        if (len == 0) return p + 1
        if ((len and 0xC0) == 0xC0) return if (p + 2 <= b.size) p + 2 else null
        p += len + 1
    }
    return null
}
