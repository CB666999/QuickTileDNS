package com.rbn.qtsettings.platform.dns

/**
 * Bounded post-TUN recovery. A cached validation flag does not prove DNS
 * works: only a fresh answer from the native strict resolver can end recovery.
 * A non-VPN physical default is required for every probe.
 */
internal class NativeDnsRevalidation(private val startedAt: Long) {
    enum class Decision { WAIT, PROBE, READY, CANCELLED, EXPIRED }

    var attempts: Int = 0
        private set
    private var lastAttemptAt: Long? = null

    fun next(
        now: Long, sameStrictSelection: Boolean, newSession: Boolean,
        physicalDefault: Boolean, strictValidated: Boolean, nativeAnswered: Boolean,
        probeInFlight: Boolean
    ): Decision {
        if (!sameStrictSelection || newSession) return Decision.CANCELLED
        if (physicalDefault && strictValidated && nativeAnswered) return Decision.READY
        if (now - startedAt >= 23_000L) return Decision.EXPIRED
        if (!physicalDefault || probeInFlight || now - startedAt < 750L || attempts >= 3)
            return Decision.WAIT
        // Allow a native attempt plus a bounded independent TLS check to finish.
        // Never stack probes or postpone recovery indefinitely.
        if (lastAttemptAt?.let { now - it < 6_000L } == true) return Decision.WAIT
        attempts++
        lastAttemptAt = now
        return Decision.PROBE
    }
}
