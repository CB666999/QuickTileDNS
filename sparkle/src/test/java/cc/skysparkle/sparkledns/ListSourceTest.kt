package cc.skysparkle.sparkledns

import java.io.IOException
import okio.Buffer
import org.junit.Assert.*
import org.junit.Test

class ListSourceTest {
    @Test fun onlyExactPublicAliasesAreReplaced() {
        val current = "https://phishing.army/download/phishing-army-domains.txt"
        for (prefix in listOf("", "www.")) for (suffix in listOf("", "_extended")) {
            val url = "https://${prefix}phishing.army/download/phishing_army_blocklist$suffix.txt"
            assertEquals(current, FilterFiles.source(url))
            for (other in listOf("$url?x=1", url.replace("phishing.army", "other.example"), "$url.bak")) {
                assertEquals(other, FilterFiles.source(other))
            }
        }
        assertEquals(current, FilterFiles.source(current))
    }

    @Test fun htmlWithEmbeddedDomainCannotReplaceAList() {
        for (prefix in listOf("\uFEFF <!DOCTYPE html>", "<HTML lang='de'>")) {
            val exception = assertThrows(IOException::class.java) {
                BlocklistParser.readDomains("local:test", Buffer().writeUtf8("$prefix\nexample.org\n</html>")) {
                    fail("HTML must not produce rules")
                }
            }
            assertTrue(listFailure(exception).contains("Webseite"))
        }
    }

    @Test fun germanOrderUsesVisibleNamesAcrossPendingAndLoadedLists() {
        val items = listOf(RemoteList("z", 0, 0, false), RemoteList("y", 8, 1), RemoteList("x", 5, 1, false))
        val labels = mapOf("z" to "zulu", "y" to "Äpfel", "x" to "Berlin")
        val ordered = FilterFiles.alphabetical(items) { labels.getValue(it.url) }
        assertEquals(listOf("y", "x", "z"), ordered.map { it.url })
        assertEquals("z", items.first().url)
        assertEquals(listOf("x", "y", "z"), FilterFiles.alphabetical(items) { it.url }.map { it.url })
    }

    @Test fun firstAutomaticDownloadHonoursRetryAndDoesNotReactivateDisabledLists() {
        val queued = RemoteList("https://example.org/list", 0, 0, false, autoStart = true)
        assertTrue(queued.due(5000, UpdateInterval.DAILY, 0))
        assertFalse(queued.due(5000, UpdateInterval.OFF, 0))
        assertFalse(queued.due(5000, UpdateInterval.SIX, 9000))
        val active = queued.replaceWith(queued.copy(count = 40), false)
        assertTrue(active.enabled)
        assertFalse(active.autoStart)
        assertFalse(active.copy(enabled = false).replaceWith(active, false).enabled)
    }
}
