package com.rbn.qtsettings.feature.dns.presentation

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.SettingsEthernet
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import cc.skysparkle.sparkledns.DdnsProvider
import cc.skysparkle.sparkledns.DdnsTarget
import com.rbn.qtsettings.QuickTileSettingsApplication
import com.rbn.qtsettings.core.designsystem.AppDialog
import com.rbn.qtsettings.core.designsystem.SettingsGroup
import com.rbn.qtsettings.core.designsystem.SettingsNavigationRow
import com.rbn.qtsettings.core.designsystem.SettingsSwitchRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

@Composable
internal fun DdnsSettings() {
    val app = LocalContext.current.applicationContext as? QuickTileSettingsApplication ?: return
    val manager = app.ddns
    val state by manager.state.collectAsState()
    val scope = rememberCoroutineScope()
    var edit by remember { mutableStateOf(false) }
    var startOnSave by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf(false) }
    val current = state.target
    fun perform(close: Boolean = false, change: () -> Unit) {
        if (saving) return
        saving = true
        failure = false
        scope.launch {
            try {
                failure = withContext(Dispatchers.IO) { runCatching(change).isFailure }
                if (!failure && close) edit = false
            } finally { saving = false }
        }
    }
    fun open(enable: Boolean) {
        startOnSave = enable
        failure = false
        edit = true
    }
    val summary = when {
        failure -> "Änderung fehlgeschlagen · Einstellungen prüfen"
        state.result.isNotBlank() -> state.result
        state.enabled -> "Aktiv · WLAN und Mobilfunk"
        else -> "Aus · unabhängig von DNS und lokalen Filtern"
    }
    SettingsGroup(items = listOf("toggle", "provider"), itemKey = { it }) { item ->
        if (item == "toggle") {
            SettingsSwitchRow("Dynamisches DNS (DDNS)", state.enabled, { enabled ->
                if (enabled && current == null) open(true)
                else perform { manager.switch(enabled) }
            }, summary = summary, icon = Icons.Outlined.SettingsEthernet, enabled = !saving)
        } else {
            SettingsNavigationRow("DDNS einrichten", Icons.Outlined.Dns, { open(state.enabled) },
                summary = current?.hostname ?: "DuckDNS oder DynDNS2 · Hostname und Zugangsdaten")
        }
    }
    if (!edit) return
    var provider by remember { mutableStateOf(current?.provider ?: DdnsProvider.DUCKDNS) }
    var name by remember { mutableStateOf(current?.hostname.orEmpty()) }
    var endpoint by remember { mutableStateOf(current?.takeIf { it.provider == DdnsProvider.DYNDNS2 }?.endpoint.orEmpty()) }
    var user by remember { mutableStateOf(current?.username.orEmpty()) }
    // Never use rememberSaveable or display an existing secret.
    var secret by remember { mutableStateOf("") }
    var deleting by remember { mutableStateOf(false) }
    val target = runCatching { DdnsTarget.parse(provider, name, endpoint, user) }.getOrNull()
    val same = current != null && target == current
    val valid = target != null && (if (secret.isEmpty()) same else target.validSecret(secret))
    val duck = provider == DdnsProvider.DUCKDNS
    val secure = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn, decorFitsSystemWindows = false)
    if (deleting) {
        AppDialog("DDNS-Zugang löschen?", { deleting = false }, "Löschen", {
            perform(close = true) { manager.clear() }
        }, confirmEnabled = !saving, dismissLabel = "Abbrechen", destructive = true, properties = secure) {
            Text("QuickTile beendet die Aktualisierungen und löscht den lokalen Zugang. Die Domain beim Anbieter bleibt bestehen.")
            if (failure) Text("Löschen fehlgeschlagen", color = MaterialTheme.colorScheme.error)
        }
        return
    }
    AppDialog("Dynamisches DNS (DDNS)", { if (!saving) edit = false },
        if (startOnSave && !state.enabled) "Aktivieren" else "Speichern", {
            val next = target ?: return@AppDialog
            val credential = secret
            val enable = startOnSave
            perform(close = true) { manager.save(next, credential, enable) }
        }, confirmEnabled = valid && !saving, dismissLabel = "Abbrechen", properties = secure) {
        Text("Anbieter", style = MaterialTheme.typography.titleSmall)
        DdnsProvider.entries.forEach { option ->
            FilterChip(selected = provider == option, onClick = {
                if (provider != option) {
                    provider = option
                    secret = ""
                    name = current?.takeIf { it.provider == option }?.hostname.orEmpty()
                }
            }, label = { Text(if (option == DdnsProvider.DUCKDNS) "DuckDNS" else "DynDNS2") })
        }
        OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), singleLine = true,
            label = { Text("Hostname") },
            placeholder = { Text(if (duck) "meinname.duckdns.org" else "meinname.example.org") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
        if (!duck) {
            OutlinedTextField(endpoint, { endpoint = it }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text("HTTPS-Adresse des Anbieters") },
                placeholder = { Text("https://anbieter.de/nic/update") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
            OutlinedTextField(user, { user = it }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text("Benutzername") })
            Text("Nur vertrauenswürdige Anbieter mit automatischer IPv4-Erkennung verwenden. Keine Parameter in die Adresse eintragen.")
        }
        OutlinedTextField(secret, { secret = it }, Modifier.fillMaxWidth(), singleLine = true,
            label = { Text(if (duck) "DuckDNS-Token" else "Update-Passwort oder Token") },
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
        if (same) Text("Leer lassen, um den gespeicherten Zugang weiterzuverwenden.")
        if (name.isNotBlank() && target == null)
            Text("Hostname oder Anbieterangaben prüfen.", color = MaterialTheme.colorScheme.error)
        if (secret.isNotEmpty() && target?.validSecret(secret) == false)
            Text("Zugangsdaten prüfen.", color = MaterialTheme.colorScheme.error)
        Text("Der Anbieter veröffentlicht deine aktuelle IPv4 unter diesem Namen. Bei Netzwechsel, nach Neustart und etwa alle 30 Minuten. Android kann die Ausführung verzögern.")
        Text("Für die geschützte Namensauflösung wird der konfigurierte DNS-Server benötigt. Kein zusätzlicher VPN-Tunnel.")
        if (state.lastSuccess > 0) Text("Zuletzt erfolgreich · " +
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(state.lastSuccess)))
        if (state.result.isNotEmpty() || failure) Text(summary)
        if (state.enabled) TextButton(enabled = same && secret.isEmpty() && !state.busy && !saving,
            onClick = { perform { manager.enqueue(true) } }) { Text("Jetzt aktualisieren") }
        if (current != null) TextButton(onClick = { deleting = true }, enabled = !saving) { Text("Zugang löschen") }
    }
}
