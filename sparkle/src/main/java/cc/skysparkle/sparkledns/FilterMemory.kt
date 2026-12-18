package cc.skysparkle.sparkledns

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** In-process samples only. No wakeups, identifiers, domain names or persistent telemetry. */
data class MemorySample(val start: Long, val peak: Long, val end: Long, val running: Boolean)

internal class HeapMeter(private val used: () -> Long = {
    Runtime.getRuntime().let { it.totalMemory() - it.freeMemory() }
}) {
    private val current = MutableStateFlow<MemorySample?>(null)
    val samples = current.asStateFlow()
    fun begin() {
        val n = used()
        current.value = MemorySample(n, n, n, true)
    }
    fun sample(finish: Boolean = false) {
        val s = current.value?.takeIf { it.running } ?: return
        val n = used()
        current.value = MemorySample(s.start, maxOf(n, s.peak), n, !finish)
    }
}

object FilterMemory {
    internal val transfer = HeapMeter()
    internal val merge = HeapMeter()
    val updates = transfer.samples
    val indexing = merge.samples
    val heapLimit: Long get() = Runtime.getRuntime().maxMemory()
    private val mapped = MutableStateFlow(0L)
    val indexBytes = mapped.asStateFlow()
    internal fun mappedBytes(value: Long) { mapped.value = value }
}

data class CacheUsage(val entries: Int, val bytes: Long, val peak: Long, val limit: Long, val evictions: Long)
