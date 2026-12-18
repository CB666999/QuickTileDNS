package com.rbn.qtsettings.platform.backup

import android.content.Context
import androidx.core.net.toUri
import com.rbn.qtsettings.feature.settings.domain.BackupDocuments
import com.rbn.qtsettings.feature.settings.domain.SettingsBackupAccess

class AndroidBackupDocuments(context: Context, private val backup: SettingsBackupAccess) : BackupDocuments {
    private val resolver = context.applicationContext.contentResolver
    override fun encrypted(reference: String, password: String, restore: Boolean) {
        val uri = reference.toUri()
        if (restore) {
            val text = read(uri)
            backup.restoreSettingsBackupJson(BackupCipher.open(text, password, "settings"))
        } else {
            val text = BackupCipher.seal(backup.exportSettingsBackupJson(), password, "settings")
            requireNotNull(resolver.openOutputStream(uri, "wt")).bufferedWriter().use { it.write(text) }
        }
    }

    override fun export(destination: String) {
        val json = backup.exportSettingsBackupJson()
        resolver.openOutputStream(destination.toUri())?.use { stream ->
            stream.writer(Charsets.UTF_8).use { it.write(json) }
        } ?: error("Could not open backup destination")
    }
    override fun restore(source: String) {
        backup.restoreSettingsBackupJson(read(source.toUri()))
    }
    private fun read(uri: android.net.Uri) = requireNotNull(resolver.openInputStream(uri)).bufferedReader().use { reader ->
        val data = StringBuilder()
        val buffer = CharArray(8192)
        while (true) {
            val count = reader.read(buffer)
            if (count < 0) break
            require(data.length + count <= 16000100)
            data.append(buffer, 0, count)
        }
        data.toString()
    }
}
