package com.rbn.qtsettings

import android.content.pm.PackageManager
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test

class ParallelInstallInstrumentedTest {
    @Suppress("DEPRECATION")
    @Test fun installedVariantHasIndependentIdentityAndProviderAuthorities() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val pm = app.packageManager
        assertEquals("com.rbn.qtsettings.sparkledns", app.packageName)
        assertEquals("QuickTileDNS", pm.getApplicationLabel(app.applicationInfo).toString())
        val authorities = pm.getPackageInfo(app.packageName, PackageManager.GET_PROVIDERS)
            .providers.orEmpty().flatMap { it.authority.split(';') }
        assertTrue(authorities.contains("${app.packageName}.shizuku"))
        assertTrue(authorities.all { it.startsWith("${app.packageName}.") })
        assertNotNull(pm.getLaunchIntentForPackage(app.packageName))
    }
}
