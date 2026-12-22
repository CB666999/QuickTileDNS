package cc.skysparkle.sparkledns

import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Endpoint health is a preference, not an availability gate. In particular
 * simultaneous failures must not prevent both endpoints from being tried.
 * The data admission/handshake budgets bound connection concurrency; the
 * independent probe never waits for a data trial. Only current tickets may
 * change health. No alternative DNS provider or plaintext fallback. */
internal class DotEndpointUnavailable : IOException("DoT endpoint selection unavailable")

internal class DotEndpointHealth(
    private val clock: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
) {
    internal data class Ticket(val address: InetAddress, val slot: String, val epoch: Long,
        val revision: Long, val trial: Boolean, val trialSerial: Long)
    private class State(val slot: String) {
        var revision = 0L
        var faults = 0
        var lastFault = Long.MIN_VALUE
        var until: Long? = null
        var trial = false
        var trialSerial = 0L
        var cooldown = 1000L
    }
    private val lock = ReentrantLock(true)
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
        Ticket(ip, s.slot, epoch, s.revision, trial, s.trialSerial)
    private fun current(t: Ticket): State? = paths[t.address]?.takeIf {
        t.epoch == epoch && t.slot == it.slot && t.revision == it.revision &&
            (!t.trial || (it.trial && t.trialSerial == it.trialSerial))
    }

    // A valid authenticated socket can still answer even if a different
    // connection to the same IP failed. Do not retire usable streams.
    fun reuse(ip: InetAddress): Ticket = lock.withLock {
        val s = state(ip)
        ticket(ip, s, false)
    }

    fun acquire(ordered: List<InetAddress>, avoid: InetAddress?, deadlineNanos: Long,
        probe: Boolean = false): Ticket = lock.withLock {
        require(ordered.isNotEmpty())
        if (deadlineNanos - System.nanoTime() <= 0) throw DotEndpointUnavailable()
        val now = clock()
        val choices = ordered.distinct().sortedBy { it == avoid }.take(64)
            .map { it to state(it) }
        val healthy = choices.firstOrNull { (_, s) -> s.until == null }
        val due = choices.firstOrNull { (_, s) ->
            s.until?.let { now >= it } == true && !s.trial
        }
        // While a healthy path exists, prefer it for ordinary traffic.
        // On simultaneous degradation, allow an early bounded trial on
        // either endpoint instead of burning the request's time in a gate.
        val early = choices.firstOrNull { !it.second.trial }
        val choice = if (probe) due ?: healthy ?: early ?: choices.first()
            else healthy ?: due ?: early ?: choices.first()
        val (ip, state) = choice
        // An already active trial must not block a dedicated probe or other
        // available handshake slots. Such fallback tickets may prove success
        // but cannot extend cooldown on additional failures.
        val trial = state.until != null && !state.trial
        if (trial) {
            state.trial = true
            state.trialSerial++
        }
        ticket(ip, state, trial)
    }

    /** Valid authenticated DNS response (including a negative DNS answer). */
    fun success(t: Ticket): Boolean = lock.withLock {
        val s = current(t) ?: return@withLock false
        val recovered = s.until != null
        s.faults = 0
        s.lastFault = Long.MIN_VALUE
        if (recovered) {
            s.revision++
            s.until = null
            s.trial = false
            s.cooldown = 1000L
        }
        recovered
    }

    /** Only actual socket-path errors, never admission/intentional cancellation
     * or certificate/response validation failures, can deprioritize an endpoint. */
    fun failure(t: Ticket): Boolean = lock.withLock {
        val s = current(t) ?: return@withLock false
        // Extra failures during an existing cooldown are not independent
        // recovery trials and must not extend it.
        if (s.until != null && !t.trial) return@withLock false
        val now = clock()
        s.faults = if (s.lastFault != Long.MIN_VALUE && now - s.lastFault in 0..5000L)
            s.faults + 1 else 1
        s.lastFault = now
        if (!t.trial && s.faults < 2) return@withLock false
        if (t.trial) s.cooldown = (s.cooldown * 2).coerceAtMost(4000L)
        s.revision++
        s.until = now + s.cooldown
        s.trial = false
        true
    }

    fun cancel(t: Ticket) = lock.withLock {
        val s = current(t) ?: return@withLock
        if (t.trial) {
            s.trial = false
            // Do not restart cooldown or invalidate independent fallback
            // tickets merely because a different request was cancelled.
        }
    }

    fun reset() = lock.withLock {
        epoch++
        paths.clear()
    }
}
