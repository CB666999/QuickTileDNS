package cc.skysparkle.sparkledns

import android.os.SystemClock

// TTL-aware LRU cache of DNS responses, keyed by the question section
class DnsCache(
    private val maxEntries: Int = 2000,
    private val maxBytes: Long = 8L * 1024 * 1024,
    private val clock: () -> Long = SystemClock::elapsedRealtime,
) {

    private class Entry(
        val response: ByteArray,
        // Offset and value of each TTL field, one pair after another
        val ttls: IntArray,
        val storedAt: Long,
        val expiresAt: Long,
        // Last moment this answer may be served stale; equals expiresAt for
        // answers that must never be reused after their TTL (other operator).
        val staleUntil: Long,
    )

    private val map = LinkedHashMap<String, Entry>(256, 0.75f, true)
    private var bytes = 0L
    private var peak = 0L
    private var evictions = 0L
    // Response, TTL table and a conservative UTF-16 key estimate, excluding VM headers.
    private fun Entry.cost(key: String) = response.size + 4L * ttls.size + 2L * key.length
    fun usage() = synchronized(map) { CacheUsage(map.size, bytes, peak, maxBytes, evictions) }

    fun get(query: ByteArray): ByteArray? = lookup(query, stale = false)

    /**
     * RFC 8767 serve-stale: only after the encrypted resolver could not answer.
     * An expired answer stays usable for [STALE_MAX_MS] and is handed out with a
     * short TTL so clients ask again as soon as the resolver is reachable.
     */
    fun getStale(query: ByteArray): ByteArray? = lookup(query, stale = true)

    /** True only for an expired entry that [getStale] could still serve. */
    fun hasStale(query: ByteArray): Boolean {
        val key = keyOf(query) ?: return false
        val now = clock()
        return synchronized(map) {
            val e = map[key] ?: return false
            now >= e.expiresAt && now < e.staleUntil
        }
    }

    private fun lookup(query: ByteArray, stale: Boolean): ByteArray? {
        val key = keyOf(query) ?: return null
        val now = clock()
        val entry = synchronized(map) {
            val e = map[key] ?: return null
            if (now >= e.staleUntil) {
                map.remove(key)
                bytes -= e.cost(key)
                return null
            }
            if (!stale && now >= e.expiresAt) return null
            e
        }
        val out = entry.response.copyOf()
        out[0] = query[0]
        out[1] = query[1]
        val elapsed = ((now - entry.storedAt) / 1000).toInt()
        val ttls = entry.ttls
        var i = 0
        while (i < ttls.size) {
            val left = ttls[i + 1] - elapsed
            put32(out, ttls[i], if (left > 0) left else if (stale) STALE_TTL else 0)
            i += 2
        }
        return out
    }

    /** Copy of [response] with every TTL lowered to at most [maxTtl] seconds. */
    fun capTtls(response: ByteArray, maxTtl: Int): ByteArray {
        val ttls = parseTtls(response) ?: return response
        val out = response.copyOf()
        var i = 0
        while (i < ttls.size) {
            if (ttls[i + 1] > maxTtl) put32(out, ttls[i], maxTtl)
            i += 2
        }
        return out
    }

    fun put(query: ByteArray, original: ByteArray, maxTtl: Int = MAX_TTL, staleOk: Boolean = true) {
        val response = if (maxTtl < MAX_TTL) capTtls(original, maxTtl) else original
        val key = keyOf(query) ?: return
        if (response.size < 12 || (response[2].toInt() and 0x02) != 0) return // truncated
        val rcode = response[3].toInt() and 0x0F
        if (rcode != 0 && rcode != 3) return // only NOERROR and NXDOMAIN

        val ttls = parseTtls(response) ?: return
        var minTtl = if (ttls.isEmpty()) NO_RECORDS_TTL else Int.MAX_VALUE
        var i = 1
        while (i < ttls.size) {
            minTtl = minOf(minTtl, ttls[i])
            i += 2
        }
        val ttl = minOf(minTtl, maxTtl, MAX_TTL)
        if (ttl <= 0) return

        val now = clock()
        synchronized(map) {
            map.remove(key)?.let { bytes -= it.cost(key) }
            val expires = now + ttl * 1000L
            val item = Entry(response.copyOf(), ttls, now, expires, if (staleOk) expires + STALE_MAX_MS else expires)
            val cost = item.cost(key)
            if (cost > maxBytes || maxEntries <= 0) return
            while (map.size >= maxEntries || bytes + cost > maxBytes) {
                val iterator = map.entries.iterator()
                val oldest = iterator.next()
                bytes -= oldest.value.cost(oldest.key)
                iterator.remove()
                evictions++
            }
            map[key] = item
            bytes += cost
            peak = maxOf(peak, bytes)
        }
    }

    // Offset and value of every TTL field except the EDNS OPT pseudo-record, as pairs in one array
    private fun parseTtls(msg: ByteArray): IntArray? {
        var pos = 12
        repeat(u16(msg, 4)) {
            pos = skipName(msg, pos) ?: return null
            pos += 4
        }
        val total = u16(msg, 6) + u16(msg, 8) + u16(msg, 10)
        // The counts come from the server; the array grows only if a message really has that many
        var ttls = IntArray(2 * minOf(total, 16))
        var n = 0
        repeat(total) {
            pos = skipName(msg, pos) ?: return null
            if (pos + 10 > msg.size) return null
            val type = u16(msg, pos)
            val ttlOffset = pos + 4
            val rdLength = u16(msg, pos + 8)
            if (type != TYPE_OPT) {
                if (n == ttls.size) ttls = ttls.copyOf(n * 2)
                ttls[n++] = ttlOffset
                ttls[n++] = minOf(u32(msg, ttlOffset), Int.MAX_VALUE.toLong()).toInt()
            }
            pos += 10 + rdLength
            if (pos > msg.size) return null
        }
        return if (n == ttls.size) ttls else ttls.copyOf(n)
    }

    private fun keyOf(query: ByteArray): String? {
        if (query.size < 12 || u16(query, 4) != 1) return null
        val end = (skipName(query, 12) ?: return null) + 4
        // Share only ordinary recursive queries. CD, AD and EDNS (including DO) affect the answer.
        if (end != query.size || u16(query, 2) != 0x0100 ||
            (6..11).any { query[it].toInt() != 0 }) return null
        val key = query.copyOfRange(12, end)
        // DNS names are case-insensitive; label length bytes never fall in A..Z
        for (i in key.indices) if (key[i] in 'A'.code.toByte()..'Z'.code.toByte()) key[i] = (key[i] + 32).toByte()
        return String(key, Charsets.ISO_8859_1)
    }

    private companion object {
        const val TYPE_OPT = 41
        const val MAX_TTL = 3600
        const val NO_RECORDS_TTL = 30
        // RFC 8767: recommended stale answer TTL and a bounded stale window.
        const val STALE_TTL = 30
        const val STALE_MAX_MS = 6L * 60 * 60 * 1000
    }
}
