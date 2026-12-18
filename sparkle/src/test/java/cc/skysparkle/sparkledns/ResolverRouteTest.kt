package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class ResolverRouteTest {
    @Test fun privateDnsMetadataAloneCannotInvalidateObservedTunnelQuery() {
        var probes = 0
        assertTrue(verifyResolverRoute({ true }, { "vpn" }, { probes++; true }, { fail() }))
        assertEquals(1, probes)
    }

    @Test fun delayedPublicationAndTransientResolverFailureRecover() {
        var attempt = 0
        val probes = mutableListOf<Int>()
        assertTrue(verifyResolverRoute({ true }, { if (attempt == 0) null else 42 },
            { probes += it; attempt == 2 }, { attempt++ }))
        assertEquals(listOf(42, 42), probes)
    }

    @Test fun bypassNeverConfirmsLocalProtection() {
        var probes = 0
        assertFalse(verifyResolverRoute({ true }, { "vpn" }, { probes++; false }, {}))
        assertEquals(3, probes)
        assertFalse(verifyResolverRoute<String>({ true }, { null }, { fail(); true }, {}))
    }

    @Test fun networkChangeDiscardsTheOldResult() {
        var network = 1
        val probes = mutableListOf<Int>()
        assertFalse(verifyResolverRoute({ true }, { network }, {
            probes += it
            network = 2
            it == 1
        }, {}))
        assertEquals(listOf(1, 2, 2), probes)
    }

    @Test fun cancellationDuringResolverCheckCannotActivateAStaleSession() {
        var current = true
        var probes = 0
        assertFalse(verifyResolverRoute({ current }, { "vpn" },
            { probes++; current = false; true }, {}))
        assertEquals(1, probes)
    }

    @Test fun coldStartupWaitsForLargeListsBeforeRequestingTheRoute() {
        var ticks = 0
        assertTrue(awaitFilterIndex({ true }, { ticks == 65 }, { false }) { ticks++ })
        assertEquals(65, ticks)
    }

    @Test fun damagedCancelledOrStalledIndexDoesNotOpenATunnel() {
        assertFalse(awaitFilterIndex({ true }, { true }, { true }) { fail() })
        assertFalse(awaitFilterIndex({ false }, { true }, { false }) { fail() })
        var ticks = 0
        assertFalse(awaitFilterIndex({ true }, { false }, { false }) { ticks++ })
        assertEquals(300, ticks)
    }
}
