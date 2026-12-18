package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test

class RefreshPolicyTest {
    @Test fun onlyOverdueEnabledListsAreSelected() {
        val now = 1000000000L
        val old = RemoteList("https://example.org", 5, now - 86400000L)
        assertTrue(old.due(now, UpdateInterval.DAILY, 0))
        assertFalse(old.due(now, UpdateInterval.OFF, 0))
        assertFalse(old.copy(enabled = false).due(now, UpdateInterval.DAILY, 0))
        assertFalse(old.copy(updated = now - 1).due(now, UpdateInterval.SIX, 0))
        assertFalse(old.due(now, UpdateInterval.DAILY, now + 1800000))
        assertTrue(old.due(now, UpdateInterval.DAILY, now))
        assertTrue(old.copy(updated = now + 1).due(now, UpdateInterval.DAILY, 0))
    }

    @Test fun cancellationIsSticky() {
        val guard = TransferGuard()
        guard.checkActive()
        guard.cancel()
        assertTrue(runCatching { guard.checkActive() }.exceptionOrNull() is java.io.IOException)
    }
}
