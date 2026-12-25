package cc.skysparkle.sparkledns

import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.transform

enum class QueryStatus { OK, CACHED, BLOCKED, FAILED }

class QueryEntry(
    val id: Long,
    val time: Long,
    val domain: String,
    val type: Int,
    val status: QueryStatus,
    val latencyMs: Int,
    // App that asked (Android 10+), -1 when Android does not say
    val uid: Int,
    val sources: List<String> = emptyList(),
    val rcode: Int? = null,
    val resolver: String = "NextDNS",
    val protocol: String = "DoH",
)

// Optional in-memory history. No counters or disk writes.
object QueryLog {
    const val MAX_ENTRIES = 500
    private const val MAX_BLOCKED_DOMAINS = 500
    private const val BLOCK_WINDOW = 2000

    // A burst of A/HTTPS queries can evict the start of a page load. Hold one
    // real event per blocked domain, bounded by both distinct names and traffic.
    private val lastBlocks = linkedMapOf<String, QueryEntry>()

    private val entries = ArrayDeque<QueryEntry>()
    private var nextId = 0L
    private val version = MutableStateFlow(0L)

    // The last snapshot, handed out again while the log has not changed
    private var lastSnapshot: List<QueryEntry> = emptyList()
    private var snapshotVersion = 0L

    // Fires right away, then at most once a second while queries keep coming: a busy log refreshes
    // the screen no more often than the old one-second polling did, and an idle one not at all
    fun changes(): Flow<Long> = version.transform {
        emit(it)
        delay(1000)
    }

    private val recordingState = MutableStateFlow(false)
    val recordingEnabled = recordingState.asStateFlow()
    val recording: Boolean get() = recordingState.value

    @Synchronized fun enableRecording(value: Boolean) {
        if (!value) clear()
        recordingState.value = value
    }

    fun record(question: DnsMessage.Question?, status: QueryStatus, latencyMs: Int, uid: Int,
        rcode: Int? = null, resolver: String = "NextDNS", protocol: String = "DoH",
        blockedBy: List<String>? = null,
        failureSource: String? = null, authenticatedResponse: ByteArray? = null) {
        if (question != null && status != QueryStatus.BLOCKED)
            DnsDiagnosis.query(protocol, status, latencyMs, question, rcode, failureSource, authenticatedResponse)
        if (!recording || question == null) return
        synchronized(this) {
            if (recording) add(question, status, latencyMs, uid, rcode, resolver, protocol, blockedBy)
        }
    }

    fun add(question: DnsMessage.Question?, status: QueryStatus, latencyMs: Int, uid: Int,
        rcode: Int? = null, resolver: String = "NextDNS", protocol: String = "DoH",
        blockedBy: List<String>? = null) {
        if (question == null) return
        val time = System.currentTimeMillis()
        val sources = if (status == QueryStatus.BLOCKED)
            blockedBy ?: Blocklist.sourceNames(question.name, question.type)
        else emptyList()
        synchronized(this) {
            if (entries.size >= MAX_ENTRIES) entries.removeFirst()
            val entry = QueryEntry(nextId++, time, question.name.ifEmpty { "." }, question.type, status,
                latencyMs, uid, sources, rcode, resolver, protocol)
            entries.addLast(entry)
            if (status == QueryStatus.BLOCKED) {
                lastBlocks.remove(entry.domain)
                lastBlocks[entry.domain] = entry
            }
            if (entry.id >= BLOCK_WINDOW || lastBlocks.size > MAX_BLOCKED_DOMAINS) {
                val iterator = lastBlocks.values.iterator()
                while (iterator.hasNext()) {
                    val oldest = iterator.next()
                    if (lastBlocks.size <= MAX_BLOCKED_DOMAINS && entry.id - oldest.id < BLOCK_WINDOW) break
                    iterator.remove()
                }
            }
            version.value++
        }
    }

    // Newest first. Builds a real copy: on API 35+ List.reversed() resolves to a live JDK view,
    // and on older devices that method does not exist at all. While the log does not change the
    // same list comes back, so a screen refreshed with it has nothing to update.
    @Synchronized
    fun snapshot(): List<QueryEntry> {
        val current = version.value
        if (snapshotVersion != current) {
            lastSnapshot = List(entries.size) { entries[entries.size - 1 - it] }
            snapshotVersion = current
        }
        return lastSnapshot
    }

    // Append only older blocks. The normal 500-query snapshot is never deduplicated.
    @Synchronized
    fun history(): List<QueryEntry> {
        val recent = snapshot()
        val oldest = recent.lastOrNull()?.id ?: return recent
        if ((lastBlocks.values.firstOrNull()?.id ?: oldest) >= oldest) return recent
        val older = lastBlocks.values.takeWhile { it.id < oldest }
        return recent + older.asReversed()
    }

    @Synchronized
    fun clear() {
        lastBlocks.clear()
        entries.clear()
        lastSnapshot = emptyList()
        version.value++
    }
}
