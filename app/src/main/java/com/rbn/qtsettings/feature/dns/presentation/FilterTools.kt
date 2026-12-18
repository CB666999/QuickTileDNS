package com.rbn.qtsettings.feature.dns.presentation

import androidx.compose.foundation.layout.Row
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import cc.skysparkle.sparkledns.*
import com.rbn.qtsettings.core.designsystem.AppDialog
import kotlinx.coroutines.*

@Composable
internal fun DomainEditor(allow: Boolean, close: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val entries by (if (allow) Blocklist.allowed else Blocklist.custom).collectAsState()
    var input by remember { mutableStateOf("") }
    var search by remember { mutableStateOf("") }
    var message by remember { mutableStateOf("") }
    var limit by remember { mutableIntStateOf(30) }
    var temporary by remember { mutableStateOf(Blocklist.remaining()) }
    LaunchedEffect(allow) {
        while (allow) {
            temporary = Blocklist.remaining()
            delay(5000)
        }
    }
    fun add(text: String) {
        scope.launch {
            val count = withContext(Dispatchers.IO) {
                runCatching { Blocklist.importDomains(context, text, allow) }.getOrDefault(0)
            }
            message = if (count > 0) "$count gültige Domains verarbeitet" else "Keine gültigen Domains oder Datei zu groß"
            if (count > 0 && input == text) input = ""
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            val text = withContext(Dispatchers.IO) { runCatching { FilterFiles.read(context, uri) }.getOrNull() }
            if (text == null) message = "Datei nicht lesbar" else add(text)
        }
    }
    AppDialog(if (allow) "Domain-Ausnahmen" else "Eigene Sperrliste", close, "Fertig", close) {
        Text(if (allow) "Gilt lokal für die Domain und alle Unterdomains. Der DNS-Anbieter kann sie weiterhin sperren."
            else "Eigene Sperren umfassen alle Unterdomains. Doppelte Einträge werden zusammengefasst. Lokale Ausnahmen haben Vorrang.")
        if (!allow) Text("Bedingte Regeln als Filterliste hinzufügen. Hier gelten Sperren für alle DNS-Typen.", style = MaterialTheme.typography.bodySmall)
        OutlinedTextField(input, { input = it; message = "" }, maxLines = 4, label = { Text("Domains · eine pro Zeile") })
        TextButton(onClick = { add(input) }, enabled = input.isNotBlank()) { Text("Dauerhaft hinzufügen") }
        TextButton(onClick = { picker.launch(arrayOf("text/*", "application/octet-stream")) }) { Text("Textdatei importieren") }
        val domain = BlocklistParser.normalize(input)
        if (allow && domain != null) {
            Text("Zeitweise erlauben")
            Row {
                listOf(5, 15, 60).forEach { mins ->
                    TextButton(onClick = {
                        Blocklist.allowFor(domain, mins)
                        temporary = Blocklist.remaining()
                        input = ""
                    }) { Text("$mins Min.") }
                }
            }
        }
        TextButton(enabled = domain != null, onClick = {
            if (domain != null) scope.launch {
                val sources = withContext(Dispatchers.IO) {
                    Blocklist.ensureLoaded(context)
                    Blocklist.inspect(domain).matches.byListName()
                }
                val state = if (Blocklist.isBlocked(domain)) "A · lokal gesperrt" else "A · lokal erlaubt"
                message = state + " · " + sources.joinToString().ifEmpty { "Kein Treffer in aktiven Listen" }
            }
        }) { Text("Domain prüfen") }
        if (message.isNotBlank()) Text(message)
        if (allow) temporary.forEach { (name, minutes) ->
            TextButton(onClick = { Blocklist.revokeTemporary(name); temporary = Blocklist.remaining() }) {
                Text("$name · $minutes Min. · Beenden")
            }
        }
        OutlinedTextField(search, { search = it; limit = 30 }, singleLine = true, label = { Text("Suche · ${entries.size} Domains") })
        val filtered = remember(entries, search) { entries.filter { it.contains(search.trim(), true) } }
        filtered.take(limit).forEach { item ->
            Text(item)
            TextButton(onClick = {
                scope.launch(Dispatchers.IO) {
                    if (allow) Blocklist.removeAllowed(context, item) else Blocklist.removeCustom(context, item)
                }
            }) { Text("Entfernen") }
        }
        if (filtered.size > limit) TextButton(onClick = { limit += 30 }) { Text("Mehr anzeigen") }
    }
}
