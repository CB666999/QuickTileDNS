package com.rbn.qtsettings.feature.dns.presentation

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import cc.skysparkle.sparkledns.DnsDiagnosis
import com.rbn.qtsettings.core.designsystem.AppDialog
import com.rbn.qtsettings.platform.dns.DiagnosisDocuments
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
internal fun DiagnosisDialog(close: () -> Unit) {
    val context = LocalContext.current
    val app = context.applicationContext
    val scope = rememberCoroutineScope()
    val view by DnsDiagnosis.view.collectAsState()
    var duration by remember { mutableIntStateOf(60) }
    var choose by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<String?>(null) }
    val durations = listOf(15 to "15 Minuten", 30 to "30 Minuten", 60 to "1 Stunde",
        480 to "8 Stunden", 1440 to "24 Stunden").toMap()
    LaunchedEffect(app) { withContext(Dispatchers.IO) { DnsDiagnosis.load(app) } }

    fun export(uri: android.net.Uri?) {
        val content = pending
        pending = null
        if (uri == null) return
        if (content == null) { message = "Export erneut starten."; return }
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    DiagnosisDocuments.write(context, uri, content)
                }.isSuccess
            }
            message = if (result) "Bericht gespeichert." else "Bericht konnte nicht gespeichert werden."
        }
    }

    val jsonExport = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { export(it) }
    val textExport = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { export(it) }
    val report = remember(view.report) { view.report?.let { runCatching { JSONObject(it) }.getOrNull() } }

    AppDialog(
        title = "Diagnosemodus",
        onDismissRequest = close,
        confirmLabel = "Schließen",
        onConfirm = close,
    ) {
        Text("Misst DNS-Abbrüche, VPN-Ereignisse und Wiederherstellung. Speichert keine abgefragten Domains, IP-Adressen oder Profil-IDs.")
        if (!view.running) {
            Box {
                OutlinedButton(onClick = { choose = true }, enabled = !busy) {
                    Text("Testdauer: ${durations.getValue(duration)} ▾")
                }
                DropdownMenu(expanded = choose, onDismissRequest = { choose = false }) {
                    durations.forEach { (minutes, label) ->
                        DropdownMenuItem(text = { Text(label) }, onClick = { duration = minutes; choose = false })
                    }
                }
            }
            if (report != null) Text("Eine neue Messung ersetzt den vorherigen Bericht.", style = MaterialTheme.typography.bodySmall)
            Button(enabled = !busy, onClick = {
                busy = true
                message = null
                scope.launch {
                    val success = withContext(Dispatchers.IO) { runCatching { DnsDiagnosis.start(app, duration) }.isSuccess }
                    if (!success) message = "Messung konnte nicht gestartet werden."
                    busy = false
                }
            }) { Text("Messung starten") }
        } else {
            Button(enabled = !busy, onClick = {
                busy = true
                scope.launch {
                    withContext(Dispatchers.IO) { DnsDiagnosis.stop(app) }
                    busy = false
                }
            }) { Text("Messung beenden") }
        }
        report?.let { r ->
            HorizontalDivider()
            val status = when (r.optString("state")) {
                "running" -> "Messung läuft"
                "completed" -> "Messzeit erreicht"
                "stopped" -> "Manuell beendet"
                "process_interrupted" -> "Durch Prozessende unterbrochen"
                else -> "Unvollständige Messung"
            }
            Text(status, style = MaterialTheme.typography.titleMedium)
            Text("Dauer: ${timeLabel(r.optLong("elapsed_ms"))} / ${timeLabel(r.optLong("planned_ms"))}")
            if (view.running) LinearProgressIndicator(
                progress = { (r.optLong("elapsed_ms").toFloat() / r.optLong("planned_ms").coerceAtLeast(1)).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth()
            )
            for ((key, name) in listOf("dot" to "DoT")) {
                val counts = r.optJSONObject(key) ?: continue
                Text(name, style = MaterialTheme.typography.titleSmall)
                Text("${counts.optLong("total")} Anfragen · ${counts.optLong("locally_blocked")} blockiert")
                if (counts.has("failed_dnssec_test")) {
                    val other = counts.optLong("failed_other")
                    Text("Sonstige fehlgeschlagene DNS-Anfragen: $other",
                        color = if (other > 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                    if (other > 0) {
                        Text("Resolver/Transport: ${counts.optLong("failed_resolver")} · Lokal: ${counts.optLong("failed_local")} · SERVFAIL: ${counts.optLong("failed_other_servfail")} · Unzugeordnet: ${counts.optLong("failed_unclassified")}",
                            style = MaterialTheme.typography.bodySmall)
                    }
                    Text("DNSSEC-Testablehnungen: ${counts.optLong("failed_dnssec_test")}")
                    Text("Fehlgeschlagene Anfragen gesamt (Rohzähler): ${counts.optLong("failed")}",
                        style = MaterialTheme.typography.bodySmall)
                    Text("Interne fehlgeschlagene Verbindungsversuche: DoT ${counts.optLong("transport_attempts_failed")} · Bootstrap ${counts.optLong("bootstrap_attempts_failed")}",
                        style = MaterialTheme.typography.bodySmall)
                } else {
                    Text("Fehlgeschlagene Anfragen: ${counts.optLong("failed")} (älterer Bericht, noch ohne getrennte Zähler)")
                }
                Text("Extern erfolgreich: ${counts.optLong("upstream_ok")} · Cache: ${counts.optLong("cached")}")
                Text("Ø Resolver: ${counts.optLong("mean_resolver_ms")} ms · Max: ${counts.optLong("max_resolver_ms")} ms",
                    style = MaterialTheme.typography.bodySmall)
            }
            Text("Verschlüsselte Prüfungen: ${r.optLong("encrypted_probes_ok")} OK, ${r.optLong("encrypted_probes_failed")} Fehler, ${r.optLong("encrypted_probes_skipped")} übersprungen")
            Text("Beobachtete Resolver-Störung: bis ${timeLabel(r.optLong("longest_observed_resolver_failure_ms"))}" +
                if (r.optBoolean("resolver_failure_open")) " (noch ohne bestätigte Erholung)" else "")
            Text("Akku (gesamtes Gerät): ${battery(r, "battery_start_percent")} → ${battery(r, "battery_last_percent")}")
            Text("Messlücken: längster Abtastabstand ${timeLabel(r.optLong("max_sample_gap_ms"))}")
            if (r.optLong("events_dropped") > 0) Text("Ältere Ereignisse ausgelassen: ${r.optLong("events_dropped")}")
            Text("Bericht speichern", style = MaterialTheme.typography.titleSmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = {
                    pending = view.report
                    jsonExport.launch("QuickTileDNS-${com.rbn.qtsettings.BuildConfig.VERSION_NAME}-Diagnose.json")
                }) { Text("JSON") }
                OutlinedButton(onClick = {
                    pending = view.report?.let(DnsDiagnosis::asText)
                    textExport.launch("QuickTileDNS-${com.rbn.qtsettings.BuildConfig.VERSION_NAME}-Diagnose.txt")
                }) { Text("TXT") }
            }
            if (!view.running) TextButton(enabled = !busy, onClick = {
                busy = true
                scope.launch {
                    val success = withContext(Dispatchers.IO) { runCatching { DnsDiagnosis.clear(app) }.isSuccess }
                    message = if (!success) "Bericht konnte nicht gelöscht werden." else null
                    busy = false
                }
            }) { Text("Bericht löschen") }
        }
        if (view.storageError) Text("Zwischenspeicherung fehlgeschlagen. Bericht jetzt exportieren.", color = MaterialTheme.colorScheme.error)
        message?.let { Text(it) }
        Text("Die Messung läuft auch bei geschlossenem Dialog, solange Android den Prozess ausführt. Keine garantierte Hintergrundmessung bei Prozessende oder Tiefschlaf. Nur bei bestätigtem DNS-VPN werden zusätzliche verschlüsselte Prüfungen gesendet. Kein unabhängiger DNS-Leak- oder IPv6-Test.", style = MaterialTheme.typography.bodySmall)
    }
}

private fun timeLabel(ms: Long): String {
    val seconds = ms.coerceAtLeast(0) / 1000
    return if (seconds >= 60) "${seconds / 60} min ${seconds % 60} s" else if (seconds > 0) "$seconds s" else "$ms ms"
}
private fun battery(report: JSONObject, field: String) = if (report.isNull(field)) "–" else "${report.optInt(field)} %"
