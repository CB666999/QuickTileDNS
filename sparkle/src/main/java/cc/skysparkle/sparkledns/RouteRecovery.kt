package cc.skysparkle.sparkledns

/** Main-thread coordinator for a single TUN. Only successful challenges publish protection.
 * Link changes coalesce and invalidate stale results. A failed challenge never closes the TUN. */
internal class RouteRecovery(
    private val current: () -> Boolean,
    private val schedule: (Runnable, Long) -> Unit,
    private val remove: (Runnable) -> Unit,
    private val check: ((Boolean) -> Unit) -> Unit,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
    private val report: (Boolean) -> Unit,
) {
    private var stopped = false
    private var running = false
    private var changed = false
    private var failures = 0
    private var dueAt: Long? = null

    private val task = Runnable {
        dueAt = null
        if (!stopped && current() && !running) {
            running = true
            changed = false
            check(::complete)
        }
    }

    private fun enqueue(delay: Long) {
        val deadline = clock() + delay
        // Coalesce bursts without postponing a check already due sooner.
        // Otherwise LinkProperties callbacks can starve the initial challenge.
        if (dueAt?.let { it <= deadline } == true) return
        remove(task)
        dueAt = deadline
        schedule(task, delay)
    }

    fun request(delay: Long = 400) {
        if (stopped || !current()) return
        if (running) changed = true else enqueue(delay)
    }

    private fun complete(success: Boolean) {
        if (!running) return
        running = false
        if (stopped || !current()) return
        if (changed) {
            enqueue(400)
            return
        }
        report(success)
        if (success) failures = 0
        else if (!stopped && current()) {
            enqueue(retryDelay(failures))
            failures = (failures + 1).coerceAtMost(5)
        }
    }

    fun stop() {
        stopped = true
        dueAt = null
        remove(task)
    }
}

internal fun retryDelay(failures: Int) = (2000L shl failures.coerceIn(0, 5)).coerceAtMost(60_000L)
