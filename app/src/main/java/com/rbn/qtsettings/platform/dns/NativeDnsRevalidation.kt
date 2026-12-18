package com.rbn.qtsettings.platform.dns

/**
 * Bounded post-TUN network revalidation. A VPN or missing physical default
 * is never a valid target. This policy does not change DNS configuration.
 */
internal class NativeDnsRevalidation(private val startedAt: Long) {
    enum class Decision { WAIT, REFRESH, READY, CANCELLED, EXPIRED }

    var attempts: Int = 0
        private set
    private var lastAttemptAt: Long? = null

    fun next(
        now: Long, sameStrictSelection: Boolean, newSession: Boolean,
        physicalDefault: Boolean, strictValidated: Boolean
    ): Decision {
        if (!sameStrictSelection || newSession) return Decision.CANCELLED
        // Validation flags can survive the VPN handover while the resolver is stale.
        // Request at least one fresh strict-DNS evaluation on the physical default.
        if (physicalDefault && strictValidated && attempts > 0 &&
            lastAttemptAt?.let { now - it >= 7_000L } == true) return Decision.READY
        if (now - startedAt >= 23_000L) return Decision.EXPIRED
        if (!physicalDefault || now - startedAt < 750L || attempts >= 3)
            return Decision.WAIT
        if (lastAttemptAt?.let { now - it < 7_000L } == true) return Decision.WAIT
        attempts++
        lastAttemptAt = now
        return Decision.REFRESH
    }
}
