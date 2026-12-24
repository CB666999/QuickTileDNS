package com.rbn.qtsettings

import android.app.Application
import com.rbn.qtsettings.platform.dns.RecoveryLease
import cc.skysparkle.sparkledns.DohVpnService
import cc.skysparkle.sparkledns.Prefs
import com.rbn.qtsettings.platform.dns.SparkleBridge
import com.rbn.qtsettings.app.AppContainer
import androidx.compose.ui.AndroidComposeUiFlags
import androidx.compose.ui.ExperimentalComposeUiApi

class QuickTileSettingsApplication : Application() {
    internal val ddns by lazy { com.rbn.qtsettings.platform.ddns.DdnsManager(this) }
    val container: AppContainer by lazy { AppContainer(this) }

    @OptIn(ExperimentalComposeUiApi::class)
    override fun onCreate() {
        super.onCreate()
        if (Application.getProcessName() == "$packageName:dns_recovery") return
        Prefs(this).restoreQueryRecording()
        DohVpnService.keepStrict = { SparkleBridge.keepStrict(this) }
        DohVpnService.onStarting = { if (!SparkleBridge.keepStrict(this) && SparkleBridge.owns(this)) RecoveryLease.bind(this, it) }
        SparkleBridge.recoverAtLaunch(this)
        DohVpnService.strictStillSelected = { SparkleBridge.strictStillSelected(this) }
        DohVpnService.requestId = { SparkleBridge.activeRequestId(this) }
        DohVpnService.alwaysOnStart = { SparkleBridge.claimAlwaysOn(this) }
        DohVpnService.onReady = { SparkleBridge.connected(this, it, requireLease = true) }
        DohVpnService.beforeReconnect = { id ->
            synchronized(SparkleBridge) {
                id != null && id == SparkleBridge.requestId(this) && SparkleBridge.enabled(this) &&
                    SparkleBridge.canReconnect(this) && SparkleBridge.restore(this, forget = false) &&
                    android.net.VpnService.prepare(this) == null
            }
        }
        DohVpnService.onStopping = { SparkleBridge.stopped(this, it, releaseLease = false) }
        DohVpnService.onReleased = { SparkleBridge.released(this, it) }
        Thread({
            SparkleBridge.syncProfile(this)
            runCatching { ddns.resume() }
            runCatching { com.rbn.qtsettings.platform.update.AppUpdates(this).schedule() }
            // Remove pre-2.4 statistics, including an interrupted atomic write.
            deleteFile("stats.bin")
            deleteFile("stats.bin.tmp")
            cc.skysparkle.sparkledns.Blocklist.ensureLoaded(this)
            runCatching { cc.skysparkle.sparkledns.Blocklist.addBypassProtectionOnce(this) }
            cc.skysparkle.sparkledns.AutoUpdate.apply(this)
            cc.skysparkle.sparkledns.AutoUpdate.runIfDue(this)
        }, "sparkle-storage").start()
        // Compose UI 1.12.0 can dispatch StopInput before the next field's StartInput,
        // briefly hiding the IME during focus transfers (notably Samsung Keyboard).
        // Use frame-batched input commands until our stable Compose version includes:
        // https://android.googlesource.com/platform/frameworks/support/+/f3d1e1632c81ceeec2a0cd5f14a3ef985d0f8f80
        // Remove this workaround after upgrading and rechecking field switches and Back.
        AndroidComposeUiFlags.isOutOfFrameSchedulerForTextInputEventsEnabled = false
    }
}
