package com.rbn.qtsettings

import android.app.job.JobScheduler
import android.content.Context
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import cc.skysparkle.sparkledns.DdnsProvider
import cc.skysparkle.sparkledns.DdnsTarget
import cc.skysparkle.sparkledns.Prefs
import com.rbn.qtsettings.platform.ddns.DdnsJob
import com.rbn.qtsettings.platform.ddns.DdnsManager
import com.rbn.qtsettings.platform.ddns.binding
import com.rbn.qtsettings.platform.dns.SparkleBridge
import com.rbn.qtsettings.platform.update.DeviceSecret
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DdnsInstrumentedTest {
    @Test fun encryptedCredentialIsBoundToOneTargetAndDisablingCancelsJobs() {
        assumeTrue(Build.HARDWARE in setOf("goldfish", "ranchu"))
        val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as QuickTileSettingsApplication
        val manager = app.ddns
        assumeTrue(manager.state.value.target == null && Prefs(app).resolve().url.isBlank())
        val vpn = SparkleBridge.enabled(app)
        val token = java.util.UUID.randomUUID().toString()
        val target = DdnsTarget.parse(DdnsProvider.DYNDNS2, "host.example", "https://provider.invalid/nic/update", "user")
        val other = DdnsTarget.parse(DdnsProvider.DYNDNS2, "host.example", "https://second.invalid/nic/update", "user")
        val prefs = app.getSharedPreferences("private_ddns", Context.MODE_PRIVATE)
        val scheduler = requireNotNull(app.getSystemService(JobScheduler::class.java))
        fun jobs() = scheduler.allPendingJobs.filter { it.service.className == DdnsJob::class.java.name }
        try {
            manager.save(target, token, false)
            assertFalse(manager.state.value.enabled)
            assertTrue(jobs().isEmpty())
            assertFalse(prefs.all.values.any { it.toString().contains(token) })
            val ciphertext = requireNotNull(prefs.getString("secret", null))
            val key = DeviceSecret("quicktile.ddns.v1")
            assertEquals(token, key.open(ciphertext, target.binding()))
            assertTrue(runCatching { key.open(ciphertext, other.binding()) }.isFailure)
            assertTrue(runCatching { manager.save(other, "", false) }.isFailure)
            manager.switch(true)
            assertTrue(jobs().any { it.isPersisted && it.isPeriodic })
            assertTrue(DdnsManager(app).state.value.enabled)
            manager.resume(immediate = true)
            assertEquals(1, jobs().count { it.isPeriodic })
            manager.switch(false)
            assertTrue(jobs().isEmpty())
            assertFalse(DdnsManager(app).state.value.enabled)
            assertEquals(vpn, SparkleBridge.enabled(app))
        } finally { manager.clear() }
        assertTrue(prefs.all.isEmpty())
        assertNull(manager.state.value.target)
    }
}
