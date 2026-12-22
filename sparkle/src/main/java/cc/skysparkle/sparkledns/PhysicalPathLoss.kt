package cc.skysparkle.sparkledns

import java.net.InetAddress

/** A protected socket is routed outside the TUN. Losing a secondary bearer is
 * not evidence that sockets on the surviving bearer have become unusable.
 * Source addresses are local implementation data and never logged. */
internal data class PhysicalPathLoss private constructor(
    val all: Boolean, private val removed: Set<InetAddress>,
) {
    val hasAffectedPaths: Boolean get() = all || removed.isNotEmpty()

    fun affects(source: InetAddress?): Boolean =
        all || (source != null && !source.isAnyLocalAddress && source in removed)

    companion object {
        val ALL = PhysicalPathLoss(true, emptySet())

        fun from(lost: Set<InetAddress>, surviving: Set<InetAddress>,
            hasSurvivingPhysicalNetwork: Boolean): PhysicalPathLoss =
            if (!hasSurvivingPhysicalNetwork) ALL
            else PhysicalPathLoss(false, lost - surviving)
    }
}
