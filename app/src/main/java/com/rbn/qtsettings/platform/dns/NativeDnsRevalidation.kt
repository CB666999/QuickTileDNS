package com.rbn.qtsettings.platform.dns

/**
 * Bounded post-TUN network revalidation. A VPN or missing physical default
 * is never a valid target. This policy does not change DNS configuration.
 */
internal class NativeDnsRevalidation(private val startedAt: Long) {
    enum class Decision { WAIT, REFRESH, VERIFY_CONNECTIVITY, READY, CANCELLED, EXPIRED }

    var attempts: Int = 0
        private set
    private var lastAttemptAt: Long? = null
    private var sawUnvalidated = false

    fun next(
        now: Long, sameStrictSelection: Boolean, newSession: Boolean,
        physicalDefault: Boolean, strictValidated: Boolean
    ): Decision {
        if (!sameStrictSelection || newSession) return Decision.CANCELLED
        if (physicalDefault && !strictValidated) sawUnvalidated = true
        // A genuine false -> true transition is fresh evidence. If validation
        // flags were already present at release, retain the previous settle
        // interval so a cached flag cannot suppress the initial refresh.
        if (physicalDefault && strictValidated && attempts > 0) {
            if (sawUnvalidated || lastAttemptAt?.let { now - it >= 7_000L } == true)
                return Decision.READY
            return if (now - startedAt >= 23_000L) Decision.EXPIRED else Decision.WAIT
        }
        if (now - startedAt >= 23_000L) return Decision.EXPIRED
        if (!physicalDefault || now - startedAt < 750L || attempts >= 3)
            return Decision.WAIT
        // In run 47 the network was still unvalidated after the first refresh.
        // Do not wait seven seconds before checking if real strict DNS works.
        // Only report connectivity after a successful encrypted query.
        val delay = if (attempts == 1) 2_000L else 5_000L
        if (lastAttemptAt?.let { now - it < delay } == true) return Decision.WAIT
        attempts++
        lastAttemptAt = now
        return if (attempts == 1) Decision.REFRESH else Decision.VERIFY_CONNECTIVITY
    }
}
