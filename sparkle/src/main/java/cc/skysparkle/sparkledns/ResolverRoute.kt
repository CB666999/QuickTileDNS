package cc.skysparkle.sparkledns

/** Android may report private DNS during VPN setup even if queries reach the TUN.
 * A fresh, observed query on the same local-only DNS network is the proof. */
internal fun <N : Any> verifyResolverRoute(
    current: () -> Boolean,
    localNetwork: () -> N?,
    observed: (N) -> Boolean,
    settle: () -> Unit,
): Boolean {
    repeat(3) { attempt ->
        if (attempt > 0) settle()
        if (!current()) return false
        val network = localNetwork() ?: return@repeat
        if (observed(network) && current() && localNetwork() == network) return true
    }
    return false
}

internal fun awaitFilterIndex(
    current: () -> Boolean,
    ready: () -> Boolean,
    damaged: () -> Boolean,
    waitForIndex: () -> Unit,
): Boolean {
    repeat(300) {
        if (!current() || damaged()) return false
        if (ready()) return true
        waitForIndex()
    }
    return current() && ready() && !damaged()
}
