package com.rbn.qtsettings

import android.app.job.JobScheduler
import android.content.Context
import androidx.core.content.FileProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.rbn.qtsettings.platform.update.AppUpdates
import com.rbn.qtsettings.platform.update.UpdateKey
import java.io.File
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class UpdateInstrumentedTest {
    @Test fun publicChannelUsesNoTokenAndSchedulesOnlyWeekly() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val prefs = app.getSharedPreferences("private_updates", Context.MODE_PRIVATE)
        val updates = AppUpdates(app, AppUpdates.PUBLIC_REPOSITORY)
        val scheduler = requireNotNull(app.getSystemService(JobScheduler::class.java))
        try {
            updates.clear()
            assertTrue(updates.publicSource)
            assertTrue(updates.configured)
            updates.configure("", true, true)
            assertFalse(prefs.contains("access"))
            assertTrue(updates.weekly)
            assertEquals(604800000L, requireNotNull(scheduler.getPendingJob(4917)).intervalMillis)
            updates.schedule()
            assertEquals(604800000L, requireNotNull(scheduler.getPendingJob(4917)).intervalMillis)
            updates.configure("", false, true)
            assertNull(scheduler.getPendingJob(4917))
        } finally { updates.clear() }
    }

    @Test fun localCredentialIsEncryptedAndOnlyVerifiedDirectoryIsShared() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val prefs = app.getSharedPreferences("private_updates", Context.MODE_PRIVATE)
        val updates = AppUpdates(app, "example/updates")
        val token = "github_pat_" + "x".repeat(32)
        val scheduler = requireNotNull(app.getSystemService(JobScheduler::class.java))
        try {
            updates.configure(token, true, true)
            val stored = requireNotNull(prefs.getString("access", null))
            assertFalse(stored.contains(token))
            assertEquals(token, UpdateKey.open(stored, "example/updates"))
            assertTrue(runCatching { UpdateKey.open(stored, "another/updates") }.isFailure)
            assertFalse(AppUpdates(app, "another/updates").configured)
            assertFalse(AppUpdates(app, "").sourceAvailable)
            assertEquals(604800000L, requireNotNull(scheduler.getPendingJob(4917)).intervalMillis)
            val authority = app.packageName + ".updates"
            assertTrue(runCatching { FileProvider.getUriForFile(app, authority, File(app.cacheDir, "other.apk")) }.isFailure)
            assertEquals("content", FileProvider.getUriForFile(app, authority, File(app.cacheDir, "verified-update/app.apk")).scheme)
        } finally { updates.clear() }
        assertFalse(updates.configured)
        assertNull(scheduler.getPendingJob(4917))
    }
}
