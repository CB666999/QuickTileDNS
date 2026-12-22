package cc.skysparkle.sparkledns

import java.io.InterruptedIOException
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

internal class DotAdmissionTimeout : SocketTimeoutException("DoT admission deadline")

/** Bound data requests and concurrent handshakes independently. Only
 * fresh connection creation is throttled after actual connection faults;
 * healthy/reused data lanes remain available. No retry-priority starvation. */
internal class DotPressure(
    private val clock: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
    private val normal: Int = 12, private val normalFresh: Int = 4,
) {
    private val lock = ReentrantLock(true)
    private val changed = lock.newCondition()
    private var active = 0
    private var fresh = 0
    private var failures = 0
    private var lastFailure = Long.MIN_VALUE
    private var constrained = false
    private var successes = 0

    private fun limited() = constrained && clock() - lastFailure < 10_000L
    fun limits(): Pair<Int, Int> = lock.withLock {
        normal to (if (limited()) minOf(normalFresh, 2) else normalFresh)
    }

    fun acquire(deadlineNanos: Long, newConnection: Boolean = false) {
        lock.withLock {
            while (true) {
                val remaining = deadlineNanos - System.nanoTime()
                if (remaining <= 0) throw DotAdmissionTimeout()
                val cap = if (newConnection) {
                    if (limited()) minOf(normalFresh, 2) else normalFresh
                } else normal
                if ((if (newConnection) fresh else active) < cap) {
                    if (newConnection) fresh++ else active++
                    return
                }
                val cooldown = if (newConnection && limited()) TimeUnit.MILLISECONDS.toNanos(
                    (10_000L - (clock() - lastFailure)).coerceAtLeast(1)) else remaining
                try { changed.awaitNanos(minOf(remaining, cooldown)) }
                catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw InterruptedIOException("DoT admission interrupted")
                }
            }
        }
    }

    fun release(newConnection: Boolean = false) = lock.withLock {
        if (newConnection) { check(fresh > 0); fresh-- }
        else { check(active > 0); active-- }
        changed.signalAll()
    }

    /** Only actual socket-path faults count. An admission timeout is local. */
    fun disconnect(): Boolean = lock.withLock {
        val now = clock()
        val wasLimited = limited()
        failures = if (lastFailure != Long.MIN_VALUE && now - lastFailure in 0..5_000L)
            (failures + 1).coerceAtMost(3) else 1
        lastFailure = now
        successes = 0
        if (failures >= 3 || wasLimited) constrained = true
        else constrained = false
        changed.signalAll()
        !wasLimited && constrained
    }

    /** Restore gradually only after several validated replies without new faults. */
    fun success(): Boolean = lock.withLock {
        if (!limited()) return@withLock false
        successes++
        if (successes < 4 || clock() - lastFailure < 500L) return@withLock false
        constrained = false
        failures = 0
        changed.signalAll()
        true
    }

    fun reset() = lock.withLock {
        failures = 0
        lastFailure = Long.MIN_VALUE
        constrained = false
        successes = 0
        changed.signalAll()
    }
}
