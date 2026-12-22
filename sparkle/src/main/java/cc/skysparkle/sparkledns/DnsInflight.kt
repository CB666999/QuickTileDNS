package cc.skysparkle.sparkledns

/** Only byte-identical ordinary recursive questions can share an upstream
 * transaction. Preserve flags, exact question case, and record type. Signed
 * questions and EDNS options are deliberately excluded. */
internal fun ordinaryDnsWireKey(query: ByteArray): String? {
    if (query.size < 12 || u16(query, 2) != 0x0100 || u16(query, 4) != 1 ||
        (6..11).any { query[it].toInt() != 0 }) return null
    if ((skipName(query, 12) ?: return null) + 4 != query.size ||
        DnsMessage.question(query) == null) return null
    return String(query, 2, query.size - 2, Charsets.ISO_8859_1)
}

/** Followers of a transport failure inherit its provenance, not a fictional
 * local failure or authenticated SERVFAIL. Their own deadline still applies. */
internal enum class DnsReplyOrigin(val followerFailureSource: String) {
    LOCAL("LOCAL"), AUTHENTICATED("COALESCED"), RESOLVER_FAILURE("RESOLVER")
}

/** A leader uses one upstream worker. Duplicate requests attach without
 * consuming a thread or occupying the upstream queue. Both leader count and
 * follower memory are bounded; each resolver generation owns its own table. */
internal class DnsInflight<T>(private val maxGroups: Int = 256,
    private val maxFollowers: Int = 256, private val maxPerGroup: Int = 32) {
    internal class Batch<T>(val key: String?) {
        val followers = ArrayList<T>()
    }

    private val groups = HashMap<String, Batch<T>>()
    private var followers = 0

    @Synchronized fun join(key: String?, item: T): Batch<T>? {
        if (key == null) return Batch(null)
        val current = groups[key]
        if (current != null) {
            if (followers >= maxFollowers || current.followers.size >= maxPerGroup) return Batch(null)
            current.followers.add(item)
            followers++
            return null
        }
        if (groups.size >= maxGroups) return Batch(null)
        return Batch<T>(key).also { groups[key] = it }
    }

    @Synchronized fun complete(batch: Batch<T>): List<T> {
        val key = batch.key ?: return emptyList()
        if (groups[key] !== batch) return emptyList()
        groups.remove(key)
        followers -= batch.followers.size
        return batch.followers.toList().also { batch.followers.clear() }
    }

    @Synchronized fun clear() {
        groups.values.forEach { it.followers.clear() }
        groups.clear()
        followers = 0
    }
}

/** Short-lived, exact-question failure cache. Only authenticated upstream
 * SERVFAIL replies are stored here; local deadlines and transport errors are
 * never cached. Do not mix this with the normal positive/NXDOMAIN cache. */
internal class DnsServerFailureCache(
    private val clock: () -> Long,
    private val ttlMs: Long = 2_000L,
    private val maxEntries: Int = 256,
) {
    private data class Entry(val response: ByteArray, val expiresAt: Long)
    private val entries = LinkedHashMap<String, Entry>(16, 0.75f, true)

    @Synchronized fun get(query: ByteArray): ByteArray? {
        val key = ordinaryDnsWireKey(query) ?: return null
        val item = entries[key] ?: return null
        if (clock() >= item.expiresAt) {
            entries.remove(key)
            return null
        }
        return DnsMessage.withId(item.response.copyOf(), query)
    }

    @Synchronized fun put(query: ByteArray, response: ByteArray) {
        val key = ordinaryDnsWireKey(query) ?: return
        // Cache only small, ordinary complete SERVFAIL replies with no records,
        // never EDNS-dependent, truncated, signed or oversized answers.
        if (maxEntries <= 0 || response.size != query.size ||
            !DnsMessage.isResponse(response) || DnsMessage.rcode(response) != DnsMessage.RCODE_SERVFAIL ||
            (response[2].toInt() and 2) != 0 ||
            u16(response, 4) != 1 || (6..11).any { response[it].toInt() != 0 } ||
            !response.copyOfRange(12, response.size).contentEquals(query.copyOfRange(12, query.size))) return
        entries[key] = Entry(response.copyOf(), clock() + ttlMs)
        while (entries.size > maxEntries) entries.remove(entries.keys.first())
    }

    @Synchronized fun remove(query: ByteArray) { ordinaryDnsWireKey(query)?.let { entries.remove(it) } }
    @Synchronized fun clear() { entries.clear() }
}
