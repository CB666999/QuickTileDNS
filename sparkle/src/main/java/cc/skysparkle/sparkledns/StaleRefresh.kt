package cc.skysparkle.sparkledns

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException

/**
 * RFC 8767: a stale answer may replace SERVFAIL only when the resolver said it
 * could not reach the authority (EDE 22) or hit a network error (EDE 23).
 * Any DNSSEC or policy code wins: a bogus or blocked name is never replaced
 * by an older answer. Without EDE the cause is unknown, so no stale answer.
 */
internal fun staleAllowedAfterServfail(response: ByteArray): Boolean {
    val report = servfailEdeReport(response)
    if (report.status != EdeStatus.PRESENT) return false
    val codes = report.codes
    if (codes.any { it == 1 || it == 2 || it in 5..12 || it in 15..18 }) return false
    return codes.any { it == 22 || it == 23 }
}

/**
 * RFC 8767 also asks to keep resolving after a stale answer went out. This
 * runs at most one refresh per name at a time and at most [limit] in total,
 * so a resolver outage cannot pile up background work.
 */
internal class StaleRefresher(private val executor: Executor, private val limit: Int = 32) {
    private val inFlight = ConcurrentHashMap.newKeySet<String>()

    fun schedule(key: String, work: () -> Unit): Boolean {
        if (inFlight.size >= limit || !inFlight.add(key)) return false
        return try {
            executor.execute {
                try { work() } finally { inFlight.remove(key) }
            }
            true
        } catch (_: RejectedExecutionException) {
            inFlight.remove(key)
            false
        }
    }

    fun pending(): Int = inFlight.size
}

internal fun createStaleRefreshExecutor() = java.util.concurrent.ThreadPoolExecutor(
    1, 1, 30L, java.util.concurrent.TimeUnit.SECONDS,
    java.util.concurrent.ArrayBlockingQueue(32),
    { r -> Thread(r, "dns-stale-refresh").apply { isDaemon = true } },
).apply { allowCoreThreadTimeOut(true) }
