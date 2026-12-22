package cc.skysparkle.sparkledns

import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** All callers share the same per-resolver path state. A known failing path
 * gets one fresh trial after a short cooldown rather than a retry storm.
 * Healthy alternatives remain usable; no new resolver or plaintext fallback.
 * A ticket from before a quarantine/reset cannot undo a newer observation. */
internal class DotEndpointUnavailable : IOException("DoT endpoints recovering")

internal class DotEndpointHealth(
    private val clock: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
) {
    internal data class Ticket(val address: InetAddress, val slot: String, val epoch: Long,
        val revision: Long, val trial: Boolean)
    private class State(val slot: String) {
        var revision = 0L
        var faults = 0
        var lastFault = Long.MIN_VALUE
        var until: Long? = null
        var trial = false
        var cooldown = 1000L
    }
    private val lock = ReentrantLock(true)
    private val changed = lock.newCondition()
    private val paths = LinkedHashMap<InetAddress, State>()
    private var epoch = 0L
    private var nextSlot = 0
    private fun state(ip: InetAddress): State {
        paths[ip]?.let { return it }
        // Unusual rotating resolver addresses cannot grow the state without bound.
        if (paths.size >= 64) {
            val evict = paths.entries.firstOrNull { it.value.until == null && !it.value.trial }
                ?: paths.entries.firstOrNull { !it.value.trial }
                ?: throw DotEndpointUnavailable()
            paths.remove(evict.key)
        }
        // Distinct revisions/slots survive eviction; never log addresses.
        return State("SLOT_" + (++nextSlot)).also { paths[ip] = it }
    }
    private fun ticket(ip: InetAddress, s: State, trial: Boolean) =
        Ticket(ip, s.slot, epoch, s.revision, trial)
    private fun current(t: Ticket): State? = paths[t.address]?.takeIf {
        t.epoch == epoch && t.slot == it.slot && t.revision == it.revision
    }

    fun reuse(ip: InetAddress): Ticket? = lock.withLock {
        val s = state(ip)
        if (s.until != null) null else ticket(ip, s, false)
    }

    fun acquire(ordered: List<InetAddress>, avoid: InetAddress?, deadlineNanos: Long,
        probe: Boolean = false): Ticket = lock.withLock {
        require(ordered.isNotEmpty())
        val initialEpoch = epoch
        val candidates = ordered.distinct().sortedBy { it == avoid }.take(64)
        while (true) {
            if (initialEpoch != epoch) throw DotLaneInvalidatedException()
            val remaining = deadlineNanos - System.nanoTime()
            if (remaining <= 0) throw DotEndpointUnavailable()
            val now = clock()
            val choices = candidates.map { it to state(it) }
            val due = choices.firstOrNull { (_, s) -> s.until?.let { now >= it } == true && !s.trial }
            val healthy = choices.firstOrNull { (_, s) -> s.until == null }
            val choice = if (probe) due ?: healthy else healthy ?: due
            if (choice != null) {
                val (ip, s) = choice
                val trial = s.until != null
                if (trial) s.trial = true
                return@withLock ticket(ip, s, trial)
            }
            // No busy loop and no extra time beyond this query's existing budget.
            val waitMs = choices.mapNotNull { (_, s) -> if (s.trial) null else s.until?.minus(now) }
                .minOrNull()?.coerceAtLeast(1)
            try {
                changed.awaitNanos(if (waitMs == null) remaining else
                    minOf(remaining, TimeUnit.MILLISECONDS.toNanos(waitMs)))
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("DoT endpoint wait interrupted")
            }
        }
        @Suppress("UNREACHABLE_CODE")
        throw DotEndpointUnavailable()
    }

    /** Valid authenticated DNS response (including a negative DNS answer). */
    fun success(t: Ticket): Boolean = lock.withLock {
        val s = current(t) ?: return@withLock false
        val recovered = t.trial
        s.faults = 0
        s.lastFault = Long.MIN_VALUE
        if (recovered) {
            s.revision++
            s.until = null
            s.trial = false
            s.cooldown = 1000L
        }
        changed.signalAll()
        recovered
    }

    /** Only actual socket-path errors, never admission/intentional cancellation
     * or certificate/response validation failures, can quarantine an endpoint. */
    fun failure(t: Ticket): Boolean = lock.withLock {
        val s = current(t) ?: return@withLock false
        val now = clock()
        s.faults = if (s.lastFault != Long.MIN_VALUE && now - s.lastFault in 0..5000L)
            s.faults + 1 else 1
        s.lastFault = now
        if (!t.trial && s.faults < 2) return@withLock false
        if (t.trial) s.cooldown = (s.cooldown * 2).coerceAtMost(4000L)
        s.revision++
        s.until = now + s.cooldown
        s.trial = false
        changed.signalAll()
        true
    }

    fun cancel(t: Ticket) = lock.withLock {
        val s = current(t) ?: return@withLock
        if (t.trial) {
            s.revision++
            s.trial = false
            s.until = clock() + s.cooldown
            changed.signalAll()
        }
    }

    fun reset() = lock.withLock {
        epoch++
        paths.clear()
        changed.signalAll()
    }
}
