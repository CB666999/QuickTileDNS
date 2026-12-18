package cc.skysparkle.sparkledns

internal data class Ipv4TcpPacket(
    val src: Int, val dst: Int, val sport: Int, val dport: Int,
    val seq: Int, val ack: Int, val flags: Int, val window: Int, val payload: ByteArray,
) {
    companion object {
        const val FIN = 1
        const val SYN = 2
        const val RST = 4
        const val PSH = 8
        const val ACK = 16

        fun parse(bytes: ByteArray, length: Int): Ipv4TcpPacket? {
            val ip = Packet.ipv4HeaderLength(bytes, length, 6) ?: return null
            val total = u16(bytes, 2)
            if (total - ip < 20) return null
            val header = ((bytes[ip + 12].toInt() and 240) ushr 4) * 4
            if (header < 20 || header > total - ip) return null
            return Ipv4TcpPacket(i32(bytes, 12), i32(bytes, 16), u16(bytes, ip),
                u16(bytes, ip + 2), i32(bytes, ip + 4), i32(bytes, ip + 8),
                bytes[ip + 13].toInt() and 255, u16(bytes, ip + 14),
                bytes.copyOfRange(ip + header, total))
        }

        private fun sum(bytes: ByteArray, offset: Int, length: Int, initial: Long = 0): Int {
            var value = initial
            var i = offset
            while (i + 1 < offset + length) { value += u16(bytes, i); i += 2 }
            if (i < offset + length) value += (bytes[i].toInt() and 255) shl 8
            while (value ushr 16 != 0L) value = (value and 65535) + (value ushr 16)
            return value.inv().toInt() and 65535
        }
    }

    fun reply(sequence: Int, acknowledgement: Int, bits: Int, data: ByteArray = byteArrayOf(),
              advertisedWindow: Int = 16384): ByteArray {
        require(data.size <= 4056)
        val tcpLength = 20 + data.size
        val b = ByteArray(20 + tcpLength)
        b[0] = 0x45
        put16(b, 2, b.size)
        b[6] = 0x40
        b[8] = 64
        b[9] = 6
        put32(b, 12, dst)
        put32(b, 16, src)
        put16(b, 10, sum(b, 0, 20))
        put16(b, 20, dport)
        put16(b, 22, sport)
        put32(b, 24, sequence)
        put32(b, 28, acknowledgement)
        b[32] = 0x50
        b[33] = bits.toByte()
        put16(b, 34, advertisedWindow.coerceIn(0, 65535))
        data.copyInto(b, 40)
        val pseudo = (u16(b, 12) + u16(b, 14) + u16(b, 16) + u16(b, 18) + 6 + tcpLength).toLong()
        put16(b, 36, sum(b, 20, tcpLength, pseudo))
        return b
    }
}
