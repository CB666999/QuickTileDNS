package cc.skysparkle.sparkledns

import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class ListSubscriptionTest {
    @Test fun firstFetchIsSeparateFromRefresh() {
        val saved = RemoteList("https://example.org/list", 0, 0, false)
        val fresh = saved.copy(count = 25, updated = 99)
        assertFalse(saved.refreshable)
        assertFalse(saved.due(100, UpdateInterval.DAILY, 0))
        assertTrue(saved.replaceWith(fresh, true).refreshable)
        assertFalse(saved.replaceWith(fresh, false).enabled)
        assertFalse(fresh.replaceWith(fresh, true).enabled)
        assertTrue(fresh.copy(enabled = true).replaceWith(fresh, false).enabled)
        assertFalse(fresh.copy(url = "local:test", enabled = true).due(999999999, UpdateInterval.SIX, 0))
    }

    @Test fun messagesDoNotExposeSecretAddresses() {
        assertTrue(listFailure(IOException("HTTP 403")).contains("403"))
        assertTrue(listFailure(java.net.UnknownHostException()).contains("NextDNS"))
        assertFalse(listFailure(IOException("https://example.org/?token=secret")).contains("secret"))
    }
}
