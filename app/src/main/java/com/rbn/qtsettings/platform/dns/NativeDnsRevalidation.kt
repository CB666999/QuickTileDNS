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

    private var physicalNetwork: Long? = null
    private var attemptsOnPhysical = 0
    private var replacementSeen = false
    private var strictNetwork: Long? = null
    private var confirmedFailures = 0
    private var refreshIssued = false

    /**
     * Android may recreate the underlying network while restoring Private DNS.
     * Reserve one bounded replacement probe instead of spending the entire
     * session's retry budget on a retired network handle. Missing capabilities
     * alone do not count as a replacement; the overall deadline stays fixed.
     */
    fun observePhysicalNetwork(network: Long?): Boolean {
        if (network == null || network == physicalNetwork) return false
        val replaced = physicalNetwork != null
        physicalNetwork = network
        if (replaced) {
            replacementSeen = true
            attemptsOnPhysical = 0
            lastAttemptAt = null
            strictNetwork = null
            confirmedFailures = 0
        }
        return replaced
    }

    /** Missing link properties are a transition, not a confirmed resolver failure. */
    fun observeStrictNetwork(network: Long?) {
        if (strictNetwork != network) confirmedFailures = 0
        strictNetwork = network
    }

    fun resetFailureEvidence() { confirmedFailures = 0 }

    /** Require two real native failures corroborated by authenticated DoT on
     * the same strict network; never reset Android on initial activation. */
    fun allowStrictRefresh(): Boolean {
        if (strictNetwork == null || refreshIssued) return false
        if (++confirmedFailures < 2) return false
        refreshIssued = true
        return true
    }

    fun next(
        now: Long, sameStrictSelection: Boolean, newSession: Boolean,
        physicalDefault: Boolean, strictActive: Boolean, strictValidated: Boolean, nativeAnswered: Boolean,
        probeInFlight: Boolean
    ): Decision {
        if (!sameStrictSelection || newSession) return Decision.CANCELLED
        if (physicalDefault && strictActive && strictValidated && nativeAnswered) return Decision.READY
        if (now - startedAt >= 23_000L) return Decision.EXPIRED
        if (!physicalDefault || !strictActive || probeInFlight ||
            attempts >= (if (replacementSeen) 4 else 3) || attemptsOnPhysical >= 3)
            return Decision.WAIT
        // Allow a native attempt plus a bounded independent TLS check to finish.
        // Never stack probes or postpone recovery indefinitely.
        if (lastAttemptAt?.let { now - it < 6_000L } == true) return Decision.WAIT
        attempts++
        attemptsOnPhysical++
        lastAttemptAt = now
        return Decision.PROBE
    }
}
