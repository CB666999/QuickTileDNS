package cc.skysparkle.sparkledns

import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit

/** TCP receive-side sequence space and bounded storage. A byte is acknowledged
 * only after it has been retained. Repeated/overlapping segments do not occupy
 * additional queue slots. Keep in-flight writes charged until they complete. */
internal class TcpUploadQueue(initialSequence: Int, private val maxBytes: Int = 32768,
    private val maxPackets: Int = 128) {
    enum class Result { ACCEPTED, DUPLICATE, GAP, FULL }
    private val queue = ArrayBlockingQueue<Ipv4TcpPacket>(maxPackets)
    private var bytes = 0
    private var packets = 0
    private var ended = false
    @Volatile var expected = initialSequence
        private set

    @Synchronized fun window(): Int = if (ended || packets >= maxPackets) 0 else maxBytes - bytes

    @Synchronized fun offer(p: Ipv4TcpPacket): Result {
        if (ended) return Result.DUPLICATE
        val overlap = expected - p.seq
        if (overlap < 0) return Result.GAP
        val fin = p.flags and Ipv4TcpPacket.FIN != 0
        if (overlap > p.payload.size || (overlap == p.payload.size && !fin)) return Result.DUPLICATE
        val data = p.payload.copyOfRange(overlap, p.payload.size)
        val count = data.size + if (fin) 1 else 0
        if (count > window()) return Result.FULL
        val retained = p.copy(seq = expected, payload = data)
        if (!queue.offer(retained)) return Result.FULL
        bytes += count
        packets++
        expected += count
        if (fin) ended = true
        return Result.ACCEPTED
    }

    fun poll(timeoutMs: Long): Ipv4TcpPacket? = queue.poll(timeoutMs, TimeUnit.MILLISECONDS)

    @Synchronized fun consumed(p: Ipv4TcpPacket) {
        bytes -= p.payload.size + if (p.flags and Ipv4TcpPacket.FIN != 0) 1 else 0
        packets--
        check(bytes >= 0 && packets >= 0)
    }
}
