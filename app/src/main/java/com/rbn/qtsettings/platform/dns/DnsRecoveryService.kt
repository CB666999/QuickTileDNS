package com.rbn.qtsettings.platform.dns

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.provider.Settings
import android.util.AtomicFile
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

    private fun readLease(file: File): List<String> =
        runCatching { AtomicFile(file).readFully().toString(Charsets.UTF_8).split('\n') }.getOrDefault(emptyList())

    private fun writeLease(file: File, token: String, hosts: List<String>): Boolean {
        if (hosts.isEmpty() || hosts.size > 2 || hosts.any { !cc.skysparkle.sparkledns.ResolverCatalog.valid(it) })
            return false
        val atomic = AtomicFile(file)
        val output = runCatching { atomic.startWrite() }.getOrNull() ?: return false
        return try {
            output.write((listOf(token) + hosts.distinct()).joinToString("\n").toByteArray())
            output.fd.sync()
            atomic.finishWrite(output)
            readLease(file) == listOf(token) + hosts.distinct()
        } catch (_: Exception) {
            atomic.failWrite(output)
            false
        }
    }

    fun arm(context: Context, token: String?, host: String): Boolean {
        if (token == null || token != ready) return false
        return runCatching { locked(context) { writeLease(it, token, listOf(host)) } }.getOrDefault(false)
    }

    // Before changing the borrowed native hostname, protect both the current
    // and selected hostname. A process death between Settings and preferences
    // writes must restore the strict mode for whichever one was committed.
    fun armTransition(context: Context, token: String, oldHost: String, newHost: String): Boolean {
        if (token != ready) return false
        return runCatching {
            locked(context) { file ->
                val saved = readLease(file)
                if (saved.firstOrNull() != token || oldHost !in saved.drop(1)) false
                else writeLease(file, token, listOf(oldHost, newHost))
            }
        }.getOrDefault(false)
    }

    fun release(context: Context, keepLease: Boolean = false) {
        ready = null
        if (!keepLease) runCatching { locked(context) { AtomicFile(it).delete() } }
        val old = connection ?: return
        connection = null
        runCatching { context.unbindService(old) }
    }

    fun recover(context: Context, token: String): Boolean = locked(context) { file ->
        val saved = readLease(file)
        val hosts = saved.drop(1)
        if (saved.size !in 2..3 || saved.firstOrNull() != token ||
            hosts.any { !cc.skysparkle.sparkledns.ResolverCatalog.valid(it) }) return@locked false
        val resolver = context.contentResolver
        if (Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER) !in hosts ||
            Settings.Global.getString(resolver, PRIVATE_DNS_MODE) != DNS_MODE_OFF) return@locked false
        val restored = Settings.Global.putString(resolver, PRIVATE_DNS_MODE, DNS_MODE_ON) &&
            Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == DNS_MODE_ON
        if (restored) AtomicFile(file).delete()
        restored
    }
}
