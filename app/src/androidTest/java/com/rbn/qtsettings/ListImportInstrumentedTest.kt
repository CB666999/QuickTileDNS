package com.rbn.qtsettings

import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import cc.skysparkle.sparkledns.*
import java.io.File
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ListImportInstrumentedTest {
    @Test fun savePresetsWithoutNetworkAndImportSeparateFile() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val prefs = Prefs(app)
        val original = prefs.quickTileNextDnsProfile
        val urls = FilterFiles.presets.values.toList()
        val file = File.createTempFile("filter", ".txt", app.cacheDir)
        val added = mutableListOf<String>()
        Blocklist.ensureLoaded(app)
        val existing = Blocklist.lists.value.map { it.url }.toSet()
        val newUrls = urls.filterNot { it in existing }
        try {
            prefs.quickTileNextDnsProfile = ""
            assertTrue(newUrls.isNotEmpty())
            assertEquals(newUrls.size, Blocklist.addLists(app, newUrls + newUrls))
            added.addAll(newUrls)
            assertEquals(0, Blocklist.addLists(app, urls))
            assertTrue(Blocklist.lists.value.filter { it.url in newUrls }.all { it.pending && !it.enabled })
            assertFalse(Blocklist.download(app, newUrls.first()))
            assertTrue(Blocklist.lists.value.any { it.url == newUrls.first() && it.pending })
            assertNull(Blocklist.busy.value)
            file.writeText("! comment\n||one.filtertest.example^\n0.0.0.0 two.filtertest.example\none.filtertest.example")
            val local = Blocklist.importFile(app, Uri.fromFile(file), "Offline")
            added.add(local.url)
            assertTrue(local.local && local.enabled && !local.refreshable)
            assertEquals(2, local.count)
            assertTrue(Blocklist.isBlocked("sub.one.filtertest.example"))
            assertTrue(Blocklist.isBlocked("two.filtertest.example"))
            Blocklist.setListEnabled(app, local.url, false)
            assertFalse(Blocklist.isBlocked("two.filtertest.example"))
            file.writeText("# empty")
            assertTrue(runCatching { Blocklist.importFile(app, Uri.fromFile(file), "Bad") }.isFailure)
            assertNull(Blocklist.busy.value)
            assertEquals(existing.size + added.size, Blocklist.lists.value.size)
        } finally {
            added.forEach { Blocklist.removeList(app, it) }
            prefs.quickTileNextDnsProfile = original
            file.delete()
        }
    }
}
