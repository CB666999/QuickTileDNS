package cc.skysparkle.sparkledns

import java.io.InterruptedIOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Pace new authenticated data streams only after a burst of actual stream
 * losses. A successful handshake is not evidence that DNS is usable. Keep
 * ordinary fresh exchanges registered until their first validated DNS reply
 * or failure. Existing healthy connections, the independent probe and the
 * bootstrap transport do not need a permit from this recovery coordinator. */
internal class DotFreshRecovery(
    private val clock: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
) {
    enum class Outcome { ANSWER, STREAM_LOSS, OTHER }
    enum class Change { NONE, PACED, RESTORED }
    data class Ticket internal constructor(val epoch: Long, val serial: Long, val trial: Boolean)

    private val lock = ReentrantLock(true)
    private val changed = lock.newCondition()
    private val active = HashSet<Long>()
    private val recentLosses = ArrayDeque<Long>()
    private var epoch = 0L
    private var serial = 0L
    private var recovering = false
    private var nextAt = 0L
    private var pauseMs = 250L
    private var trialAnswers = 0

    fun acquire(deadlineNanos: Long): Ticket = lock.withLock {
        while (true) {
            val remaining = deadlineNanos - System.nanoTime()
            if (remaining <= 0L) throw DotAdmissionTimeout()
            val now = clock()
            if (!recovering || (active.isEmpty() && now >= nextAt)) {
                val ticket = Ticket(epoch, ++serial, recovering)
                active.add(ticket.serial)
                return@withLock ticket
            }
            // Wait against the original request budget; no additional DNS
            // timeout, busy loop, or plaintext/provider fallback.
            val wait = if (active.isEmpty()) minOf(remaining,
                TimeUnit.MILLISECONDS.toNanos((nextAt - now).coerceAtLeast(1L))) else remaining
            try { changed.awaitNanos(wait) }
            catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("DoT recovery admission interrupted")
            }
        }
        @Suppress("UNREACHABLE_CODE")
        error("Unreachable recovery state")
    }

    fun finish(ticket: Ticket, outcome: Outcome): Change = lock.withLock {
        if (ticket.epoch != epoch || !active.remove(ticket.serial)) return@withLock Change.NONE
        val now = clock()
        var change = Change.NONE
        if (!recovering && outcome == Outcome.STREAM_LOSS) {
            while (recentLosses.isNotEmpty() && now - recentLosses.first() > 5_000L)
                recentLosses.removeFirst()
            recentLosses.addLast(now)
            if (recentLosses.size >= 3) {
                recovering = true
                trialAnswers = 0
                pauseMs = 250L
                nextAt = now + pauseMs
                recentLosses.clear()
                change = Change.PACED
            }
        } else if (recovering && ticket.trial) {
            if (outcome == Outcome.ANSWER) {
                // Two current, validated DNS answers establish recovery;
                // a stale completion from before pacing cannot clear it.
                trialAnswers++
                pauseMs = 250L
                nextAt = now
                if (trialAnswers >= 2) {
                    recovering = false
                    recentLosses.clear()
                    change = Change.RESTORED
                }
            } else {
                trialAnswers = 0
                nextAt = now + pauseMs
                if (outcome == Outcome.STREAM_LOSS) pauseMs = (pauseMs * 2).coerceAtMost(750L)
            }
        }
        changed.signalAll()
        change
    }

    fun reset() = lock.withLock {
        epoch++
        active.clear()
        recentLosses.clear()
        recovering = false
        nextAt = 0L
        pauseMs = 250L
        trialAnswers = 0
        changed.signalAll()
    }
}
