package com.rbn.qtsettings.feature.settings.presentation

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import cc.skysparkle.sparkledns.TransferGuard
import com.rbn.qtsettings.core.designsystem.AppDialog
import com.rbn.qtsettings.core.designsystem.SettingsSwitchRow
import com.rbn.qtsettings.platform.update.AppUpdates
import kotlinx.coroutines.*
import java.text.DateFormat
import java.util.Date

@Composable
internal fun UpdateDialog(close: () -> Unit) {
    val context = LocalContext.current
    val updates = remember { AppUpdates(context.applicationContext) }
    val scope = rememberCoroutineScope()
    var token by remember { mutableStateOf("") }
    var weekly by remember { mutableStateOf(updates.weekly) }
    var wifi by remember { mutableStateOf(updates.wifi) }
    var configured by remember { mutableStateOf(updates.configured) }
    var latest by remember { mutableStateOf(updates.release) }
    var last by remember { mutableLongStateOf(updates.last) }
    var message by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var guard by remember { mutableStateOf(TransferGuard()) }
    DisposableEffect(Unit) { onDispose { guard.cancel() } }
    val notify = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        if (!it) message = "Benachrichtigungen sind deaktiviert."
    }
    fun perform(action: suspend () -> String) {
        busy = true
        message = ""
        guard = TransferGuard()
        scope.launch {
            try {
                message = action()
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                message = "Vorgang fehlgeschlagen. Prüfe WLAN, DNS-Anbieter, GitHub-Zugriff und Paket. Keine Installation gestartet."
            } finally {
                configured = updates.configured
                latest = updates.release
                last = updates.last
                busy = false
            }
        }
    }
    fun install() {
        val release = latest ?: return
        perform {
            val intent = withContext(Dispatchers.IO) { updates.installer(release, guard) }
            context.startActivity(intent)
            "Paket, Version, SHA-256 und Signatur geprüft. Installation in Android bestätigen."
        }
    }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (updates.canInstall) install() else message = "Android hat die Installation nicht freigegeben."
    }
    AppDialog("App-Updates", close, "Schließen", close,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        Text("Installiert · QuickTile ${updates.version}", style = MaterialTheme.typography.titleMedium)
        Text(if (last == 0L) "Noch keine erfolgreiche Prüfung" else "Letzte Prüfung · " +
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(last)))
        if (busy) LinearProgressIndicator()
        if (message.isNotBlank()) Text(message)
        latest?.let { release ->
            Text("Verfügbar · ${release.version}", style = MaterialTheme.typography.titleMedium)
            Text(release.notes)
            Text("Android fragt vor der Installation nach. Bei Bedarf „Unbekannte Apps installieren“ für QuickTile erlauben.")
            Button(enabled = !busy, onClick = {
                if (updates.canInstall) install()
                else runCatching { permission.launch(updates.permissionIntent()) }
                    .onFailure { message = "Installationsfreigabe nicht verfügbar" }
            }) { Text("Update prüfen und installieren") }
        }
        HorizontalDivider()
        if (!updates.sourceAvailable) {
            Text("Für diese Version ist keine Update-Quelle hinterlegt. APKs bitte nur aus vertrauenswürdigen Quellen manuell installieren.")
            return@AppDialog
        }
        Text("GitHub-Update-Quelle · ${updates.repository}")
        if (updates.publicSource) {
            Text("Öffentliche Update-Quelle · kein GitHub-Token erforderlich.")
        } else {
            Text("Benötigt einen DNS-Anbieter und ein Fine-grained Token nur für dieses Repository mit Contents auf Read-only. QuickTile schützt den Zugang mit dem Android Keystore.")
            SecretField(if (configured) "Zugang ersetzen (optional)" else "GitHub-Token", token) {
                if (!busy) token = it.take(320)
            }
        }
        SettingsSwitchRow("Wöchentlich prüfen", weekly, { weekly = it }, enabled = !busy,
            summary = "Einmal pro Woche nach neuen Versionen suchen und benachrichtigen")
        SettingsSwitchRow("Nur WLAN", wifi, { wifi = it }, enabled = !busy,
            summary = "Auch für manuelle Prüfung und Download")
        Button(enabled = !busy && (configured || token.isNotBlank()), onClick = {
            perform {
                withContext(Dispatchers.IO) { updates.configure(token, weekly, wifi) }
                token = ""
                if (weekly && Build.VERSION.SDK_INT >= 33 && !updates.notifications.areNotificationsEnabled()) {
                    notify.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
                val result = withContext(Dispatchers.IO) { updates.checkNow(guard, false) }
                if (result == null) "QuickTile ist aktuell." else "Update verfügbar"
            }
        }) { Text("Speichern und jetzt prüfen") }
        if (configured) TextButton(enabled = !busy, onClick = {
            perform {
                withContext(Dispatchers.IO) { updates.clear() }
                token = ""
                weekly = false
                wifi = true
                "Update-Daten entfernt. Automatische Prüfung ist aus."
            }
        }) { Text(if (updates.publicSource) "Update-Daten löschen und Prüfung ausschalten" else "Zugang und Update-Dateien löschen") }
    }
}
