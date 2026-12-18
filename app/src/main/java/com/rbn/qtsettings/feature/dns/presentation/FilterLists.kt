package com.rbn.qtsettings.feature.dns.presentation

import androidx.compose.foundation.layout.*
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import com.rbn.qtsettings.platform.dns.SparkleBridge
import kotlinx.coroutines.withContext
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import cc.skysparkle.sparkledns.*
import com.rbn.qtsettings.core.designsystem.AppDialog
import com.rbn.qtsettings.core.designsystem.SettingsSwitchRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.text.NumberFormat
import java.util.Date

internal fun number(n: Number) = NumberFormat.getIntegerInstance().format(n)
private fun date(time: Long) = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(time))
internal fun UpdateInterval.label() = when (this) {
    UpdateInterval.OFF -> "Aus"
    UpdateInterval.DAILY -> "Täglich"
    UpdateInterval.WEEKLY -> "Wöchentlich"
    else -> "Alle $hours Stunden"
}

@Composable
internal fun FilterLists(close: () -> Unit) {
    val context = LocalContext.current
    val prefs = remember { Prefs(context) }
    val scope = rememberCoroutineScope()
    val lists by Blocklist.lists.collectAsState()
    val titles by Blocklist.titles.collectAsState()
    val ordered = remember(lists, titles) {
        FilterFiles.alphabetical(lists) { titles[it.url] ?: FilterFiles.name(it.url) }
    }
    val total by Blocklist.total.collectAsState()
    val custom by Blocklist.custom.collectAsState()
    val busy by Blocklist.busy.collectAsState()
    val progress by Blocklist.progress.collectAsState()
    val error by Blocklist.error.collectAsState()
    val failures by Blocklist.failures.collectAsState()
    val damaged by Blocklist.damaged.collectAsState()
    var adding by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var profileReady by remember { mutableStateOf(prefs.resolve().url.isNotBlank()) }
    LaunchedEffect(Unit) {
        SparkleBridge.syncProfile(context)
        profileReady = prefs.resolve().url.isNotBlank()
    }
    val chooseFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            adding = false
            message = ""
            scope.launch {
                val result = withContext(Dispatchers.IO) {
                    runCatching { Blocklist.importFile(context, uri, FilterFiles.fileName(context, uri)) }
                }
                message = result.getOrNull()?.let { "Datei hinzugefügt · ${number(it.count)} Domains" }.orEmpty()
            }
        }
    }
    var deleting by remember { mutableStateOf<RemoteList?>(null) }
    val active = lists.filter { it.enabled }
    val duplicates = (active.sumOf { it.count.toLong() } + custom.size - total).coerceAtLeast(0)
    if (adding) {
        AddFilterLists(lists, { adding = false }, { chooseFile.launch(arrayOf("*/*")) }) { count ->
            message = "$count gespeichert · Autostart gemäß Update-Einstellungen"
            adding = false
        }
        return
    }
    AppDialog("Filterlisten", close, "Fertig", close) {
        Text("${number(total)} Domains", style = MaterialTheme.typography.headlineSmall)
        Text("${active.size} aktiv · ${number(duplicates)} doppelte Einträge zusammengeführt")
        Button(onClick = { adding = true }, enabled = busy == null) { Text("Filterliste hinzufügen") }
        if (message.isNotEmpty()) Text(message)
        if (!profileReady) Text("Speichern und Dateiimport funktionieren offline. Für Downloads zuerst einen DNS-Anbieter in QuickTile auswählen.")
        if (busy != null) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
            Text("Verarbeite Liste · ${number(progress)} Einträge gelesen")
        }
        if (damaged) Text("Speicherfehler · DNS pausiert. Listen aktualisieren oder deaktivieren.", color = MaterialTheme.colorScheme.error)
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        if (active.any { it.refreshable }) TextButton(onClick = { message = ""; Blocklist.updateAll(context) }, enabled = busy == null && profileReady) {
            Text("Aktive Online-Listen aktualisieren")
        }
        ordered.forEach { item ->
            key(item.url) {
                var expanded by remember { mutableStateOf(false) }
                var title by remember { mutableStateOf(prefs.label(item.url) ?: FilterFiles.name(item.url)) }
                var draft by remember { mutableStateOf(title) }
                Card(Modifier.fillMaxWidth()) {
                    SettingsSwitchRow(titles[item.url] ?: title, item.enabled || item.autoStart, { enabled ->
                        scope.launch(Dispatchers.IO) {
                            if (item.pending) {
                                Blocklist.setAutoStart(context, item.url, enabled)
                                if (enabled) Blocklist.startDue(context)
                            } else Blocklist.setListEnabled(context, item.url, enabled)
                        }
                    }, summary = if (item.pending) "Autostart" else "${number(item.count)} Domains", enabled = busy == null)
                    Column(Modifier.padding(horizontal = 12.dp)) {
                        Text(if (item.local) "Lokale Datei · kein automatischer Download"
                            else if (item.pending && item.autoStart) "Wartet auf Download gemäß Update-Einstellungen"
                            else if (item.pending) "Gespeichert · noch nicht geladen"
                            else "Zuletzt geprüft · ${date(item.updated)}", style = MaterialTheme.typography.bodySmall)
                        if (item.url in failures) Text(if (item.pending) "Download fehlgeschlagen · Liste bleibt gespeichert" else "Update fehlgeschlagen", color = MaterialTheme.colorScheme.error)
                        Row {
                            if (!item.local) TextButton(onClick = {
                                message = ""
                                Blocklist.download(context, item.url)
                            }, enabled = busy == null && profileReady) {
                                Text(if (item.pending) "Laden und aktivieren" else "Aktualisieren")
                            }
                            TextButton(onClick = { expanded = !expanded }) { Text(if (expanded) "Weniger" else "Details") }
                        }
                        if (expanded) {
                            if (!item.local) Text(FilterFiles.source(item.url).substringBefore('?'), style = MaterialTheme.typography.bodySmall)
                            OutlinedTextField(draft, { draft = it.take(80) }, label = { Text("Listenname") }, singleLine = true)
                            TextButton(onClick = {
                                title = draft.trim().ifEmpty { FilterFiles.name(item.url) }
                                scope.launch(Dispatchers.IO) { Blocklist.rename(context, item.url, title) }
                                expanded = false
                            }) { Text("Name speichern") }
                            TextButton(onClick = { deleting = item }, enabled = busy == null) {
                                Text("Entfernen", color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }
    }
    deleting?.let { item ->
        val dismiss = { deleting = null }
        AppDialog("Liste entfernen?", dismiss, "Entfernen", {
            scope.launch(Dispatchers.IO) { Blocklist.removeList(context, item.url) }
            dismiss()
        }, dismissLabel = "Abbrechen", destructive = true) {
            Text(titles[item.url] ?: FilterFiles.name(item.url))
        }
    }
}

@Composable
private fun AddFilterLists(lists: List<RemoteList>, close: () -> Unit, file: () -> Unit, added: (Int) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var selected by remember { mutableStateOf(emptySet<String>()) }
    var url by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf(false) }
    val existing = lists.map { FilterFiles.source(it.url) }.toSet()
    val address = FilterFiles.source(url.trim())
    val valid = address.isEmpty() || (FilterFiles.valid(address) && address !in existing)
    val targets = if (address.isEmpty()) selected else selected + address
    AppDialog("Filterliste hinzufügen", close, "Hinzufügen (${targets.size})", {
        saving = true
        scope.launch {
            val result = withContext(Dispatchers.IO) { runCatching { Blocklist.addLists(context, targets, startApproved = true).also { Blocklist.startDue(context) } } }
            saving = false
            if (result.isSuccess) added(result.getOrThrow()) else failure = true
        }
    }, dismissLabel = "Zurück", confirmEnabled = valid && !saving && targets.isNotEmpty()) {
        Text("Hinzugefügte Listen starten automatisch nach dem ersten erfolgreichen Download. Es gelten deine Update-Einstellungen. Bei ausgeschalteten Updates bitte manuell laden.")
        if (failure) Text("Speichern fehlgeschlagen", color = MaterialTheme.colorScheme.error)
        TextButton(onClick = file, enabled = !saving && targets.isEmpty()) { Text("Lokale Datei importieren") }
        Text("Domain-, Hosts- und Adblock-DNS-Listen mit dnstype und important. Browserregeln werden übersprungen. Lokale Dateien werden einmal gelesen.", style = MaterialTheme.typography.bodySmall)
        OutlinedTextField(url, { url = it }, singleLine = true, label = { Text("Eigene HTTPS-Liste") },
            enabled = !saving, isError = !valid)
        if (!valid) Text(if (address in existing) "Bereits hinzugefügt" else "Gültige HTTPS-Adresse eingeben")
        Text("Vordefinierte Listen", style = MaterialTheme.typography.titleMedium)
        Text("Empfohlen sind PRO++ oder Ultimate mit TIF FULL. DynDNS, Badware Hoster und Spam TLDs können auch legitime Dienste sperren.")
        remember { FilterFiles.alphabetical(FilterFiles.presets.entries) { it.key } }.forEach { (name, source) ->
            val saved = source in existing
            SettingsSwitchRow(name, saved || source in selected, { value ->
                selected = if (value) selected + source else selected - source
            }, enabled = !saved && !saving, summary = if (saved) "Bereits hinzugefügt" else null)
        }
        Text("AdGuard DNS berücksichtigt nur einfache Domainregeln und Domain-Ausnahmen.")
    }
}

@Composable
internal fun FilterSchedule(close: () -> Unit) {
    val context = LocalContext.current
    val prefs = remember { Prefs(context) }
    val lists by Blocklist.lists.collectAsState()
    var interval by remember { mutableStateOf(prefs.updateInterval) }
    var wifi by remember { mutableStateOf(prefs.wifi) }
    var free by remember { mutableStateOf(prefs.updateWifiOnly) }
    var charging by remember { mutableStateOf(prefs.charging) }
    fun save() {
        prefs.updateInterval = interval
        prefs.wifi = wifi
        prefs.updateWifiOnly = free
        prefs.charging = charging
        AutoUpdate.apply(context)
    }
    AppDialog("Automatische Updates", close, "Fertig", close) {
        UpdateInterval.entries.sortedBy { it.hours }.forEach { option ->
            TextButton(onClick = { interval = option; save() }) {
                Text((if (interval == option) "✓  " else "") + option.label())
            }
        }
        SettingsSwitchRow("Nur WLAN", wifi, { wifi = it; save() })
        SettingsSwitchRow("Nur ungetaktete Netze", free, { free = it; save() })
        SettingsSwitchRow("Nur beim Laden", charging, { charging = it; save() })
        val oldest = lists.filter { it.refreshable }.minOfOrNull { it.updated }
        if (oldest != null && interval != UpdateInterval.OFF) {
            Text("Nächste Fälligkeit · ${date(oldest + interval.hours * 3600000L)}")
            Text("Android kann den Start wegen Akku oder Netzwerk verschieben.", style = MaterialTheme.typography.bodySmall)
        }
    }
}
