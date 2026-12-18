package com.rbn.qtsettings.feature.settings.presentation

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import com.rbn.qtsettings.core.designsystem.AppDialog

@Composable
internal fun SecretField(label: String, value: String, change: (String) -> Unit) {
    OutlinedTextField(value, change, label = { Text(label) }, singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false))
}

@Composable
internal fun SecureBackupDialog(name: String, close: () -> Unit,
                                transfer: (String, String, Boolean) -> Unit) {
    var password by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    var source by remember { mutableStateOf<String?>(null) }
    val export = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) {
        if (it != null && password.length in 12..256 && password == repeat) {
            transfer(it.toString(), password, false)
            close()
        }
    }
    val restore = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { source = it?.toString() }
    AppDialog("Verschlüsselte Sicherung", close, if (source == null) "Sichern" else "Wiederherstellen", {
        val file = source
        if (file == null) export.launch("QuickTile-$name.qtb")
        else {
            transfer(file, password, true)
            close()
        }
    }, dismissLabel = "Abbrechen", confirmEnabled = password.length in 12..256 && (source != null || password == repeat),
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn)) {
        Text("$name · AES-256-GCM. Verwende mindestens 12 Zeichen. Ohne Passwort ist keine Wiederherstellung möglich.")
        TextButton(onClick = { restore.launch(arrayOf("*/*")) }) { Text("Sicherung zum Wiederherstellen wählen") }
        if (source != null) Text("Beim Wiederherstellen werden die Einstellungen aus der gewählten Datei übernommen.")
        SecretField("Passwort", password) { password = it.take(256) }
        if (source == null) SecretField("Passwort wiederholen", repeat) { repeat = it.take(256) }
    }
}
