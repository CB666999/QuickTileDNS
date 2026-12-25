package cc.skysparkle.sparkledns

import java.util.concurrent.atomic.AtomicBoolean

/** Results from an older in-flight request must never replace a newer observation. */
internal class OrderedResolverHealth<T : Any> {
    enum class Change { STALE, UNCHANGED, CHANGED }
    private data class Observation<T>(val ticket: Long, val value: T)
    private var next = 0L
    @Volatile private var last: Observation<T>? = null
    @Synchronized fun begin(): Long = ++next
    fun get(): T? = last?.value
    @Synchronized fun publish(ticket: Long, outcome: T): Change {
        val old = last
        if (old != null && ticket <= old.ticket) return Change.STALE
        last = Observation(ticket, outcome)
        return if (old?.value == outcome) Change.UNCHANGED else Change.CHANGED
    }
}

/** One probe across startup, diagnostics, manual checks and automatic recovery.
 * This is independent of the ordinary DNS executor, not another queue. */
internal class ResolverProbeGate {
    private val busy = AtomicBoolean(false)
    fun <T : Any> tryRun(block: () -> T): T? {
        if (!busy.compareAndSet(false, true)) return null
        return try { block() } finally { busy.set(false) }
    }
}

internal enum class RecoveryProbeResult { SKIPPED, FAILED, OK }

/** The backoff grows only after a real failed upstream probe, never after a busy skip. */
internal class DnsRecoveryBackoff {
    private var next = 1000L
    fun delay(): Long = next
    /** [patient]: the emergency path is answering, so retry the refusing
     * resolver less often instead of prolonging its block (cap 15 s, else 4 s). */
    fun completed(result: RecoveryProbeResult, patient: Boolean = false) {
        when (result) {
            RecoveryProbeResult.FAILED -> next = (next * 2).coerceAtMost(if (patient) 15_000L else 4000L)
            RecoveryProbeResult.OK -> reset()
            RecoveryProbeResult.SKIPPED -> Unit
        }
    }
    fun reset() { next = 1000L }
}

/** A burst of valid DNS SERVFAIL replies warrants an independent health probe,
 * not one recovery operation per question. Scope is one resolver generation. */
internal class ServerFailureProbeLimiter(private val intervalMs: Long = 10_000L) {
    private var last: Long? = null
    @Synchronized fun acquire(now: Long): Boolean {
        val previous = last
        if (previous != null && now - previous < intervalMs) return false
        last = now
        return true
    }
}
