package com.rbn.qtsettings.platform.dns

/** Combine independent observations without inferring native DNS health from TLS alone.
 * Called on the bridge's main-thread transaction; either event can arrive first.
 */
internal class NativeProbeEvidence {
    enum class Decision { WAIT, NATIVE_READY, STRICT_REFRESH, BOTH_FAILED }
    private var native: Boolean? = null
    private var direct: Boolean? = null
    private var completed = false

    fun nativeResult(usable: Boolean): Decision {
        if (completed) return Decision.WAIT
        native = usable
        return decide()
    }

    fun directResult(usable: Boolean): Decision {
        if (completed) return Decision.WAIT
        direct = usable
        return decide()
    }

    private fun decide(): Decision {
        val decision = when {
            native == true -> Decision.NATIVE_READY
            native == false && direct == true -> Decision.STRICT_REFRESH
            native == false && direct == false -> Decision.BOTH_FAILED
            else -> Decision.WAIT
        }
        if (decision != Decision.WAIT) completed = true
        return decision
    }
}
