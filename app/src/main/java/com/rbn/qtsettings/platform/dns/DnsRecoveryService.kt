package com.rbn.qtsettings.platform.dns

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.provider.Settings
import com.rbn.qtsettings.utils.Constants.DNS_MODE_OFF
import com.rbn.qtsettings.utils.Constants.DNS_MODE_ON
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_MODE
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_SPECIFIER
import java.io.File
import java.io.RandomAccessFile

// Android releases the binding on client process death. This process must never
// initialize the VPN, UI stores or shared preferences of the main process.
class DnsRecoveryService : Service() {
    override fun onBind(intent: Intent): IBinder = Binder()

    override fun onUnbind(intent: Intent): Boolean {
        val token = intent.action ?: return false
        runCatching { RecoveryLease.recover(this, token) }
        return false
    }
}

internal object RecoveryLease {
    @Volatile private var connection: ServiceConnection? = null
    @Volatile private var ready: String? = null

    private fun <T> locked(context: Context, action: (File) -> T): T {
        val root = context.noBackupFilesDir
        return RandomAccessFile(File(root, "dns.lock"), "rw").use { file ->
            file.channel.lock().use { action(File(root, "dns.lease")) }
        }
    }

    fun bind(context: Context, token: String) {
        release(context)
        val client = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName, binder: IBinder) {
                if (connection === this) ready = token
            }
            override fun onServiceDisconnected(name: ComponentName) {
                if (connection !== this) return
                ready = null
                if (SparkleBridge.requestId(context) == token) SparkleBridge.stop(context)
            }
        }
        connection = client
        val intent = Intent(context, DnsRecoveryService::class.java).setAction(token)
        if (!runCatching { context.bindService(intent, client, Context.BIND_AUTO_CREATE) }.getOrDefault(false)) {
            connection = null
        }
    }

    fun arm(context: Context, token: String?, host: String): Boolean {
        if (token == null || token != ready) return false
        return locked(context) { file ->
            file.outputStream().use {
                it.write("$token\n$host".toByteArray())
                it.fd.sync()
            }
            true
        }
    }

    fun release(context: Context, keepLease: Boolean = false) {
        ready = null
        if (!keepLease) runCatching { locked(context) { it.delete() } }
        val old = connection ?: return
        connection = null
        runCatching { context.unbindService(old) }
    }

    fun recover(context: Context, token: String): Boolean = locked(context) { file ->
        if (!file.isFile) return@locked false
        val saved = file.readLines()
        if (saved.size != 2 || saved[0] != token || !cc.skysparkle.sparkledns.ResolverCatalog.valid(saved[1])) return@locked false
        val resolver = context.contentResolver
        if (Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER) != saved[1] ||
            Settings.Global.getString(resolver, PRIVATE_DNS_MODE) != DNS_MODE_OFF) return@locked false
        val restored = Settings.Global.putString(resolver, PRIVATE_DNS_MODE, DNS_MODE_ON) &&
            Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == DNS_MODE_ON
        if (restored) file.delete()
        restored
    }
}
