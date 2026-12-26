package com.rbn.qtsettings.feature.dns.presentation

import androidx.compose.foundation.background
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import cc.skysparkle.sparkledns.*
import cc.skysparkle.sparkledns.DnsMessage as WireDnsMessage
import com.rbn.qtsettings.core.designsystem.AppDialog
import com.rbn.qtsettings.core.designsystem.SettingsSwitchRow
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.*

internal fun QueryStatus.label() = when (this) {
    QueryStatus.OK -> "Weitergeleitet"
    QueryStatus.BLOCKED -> "Blockiert"
    QueryStatus.CACHED -> "Cache"
    QueryStatus.FAILED -> "Fehler"
}

internal fun List<String>.byListName(): List<String> =
    if (size < 2) this else FilterFiles.alphabetical(this) { it }

internal fun QueryEntry.description(): String = when (status) {
    QueryStatus.BLOCKED -> if (sources.isEmpty()) "Lokal blockiert" else "Blockiert durch " + sources.byListName().joinToString(", ")
    QueryStatus.FAILED -> "DNS-Anfrage fehlgeschlagen"
    QueryStatus.CACHED -> "Aus dem lokalen Cache"
    QueryStatus.OK -> "Antwort von $resolver über $protocol"
}

// Apply the search before collecting sources, and page only after collecting them.
internal fun List<QueryEntry>.blockingLists(): List<String> = asSequence()
    .filter { it.status == QueryStatus.BLOCKED }
    .flatMap { it.sources.asSequence() }.distinct().toList().byListName()

internal fun QueryEntry.matchesFilter(term: String, filter: QueryStatus?, source: String? = null) =
    (source == null || source in sources) && (filter == null || status == filter) && (domain.contains(term, true) ||
        WireDnsMessage.typeName(type).equals(term, true) || sources.any { it.contains(term, true) })

internal fun searchDomain(input: String): String? {
    val name = input.trim().lowercase().removeSuffix(".")
    return name.takeIf { it.length in 3..253 && BlocklistParser.normalize(it) == it }
}

internal fun FilterDecision.ruleLabel(): String = when {
    !available -> "Sperrlisten nicht verfügbar"
    !enabled -> "Lokale Filter ausgeschaltet"
    exception != null -> "Lokal erlaubt · $exception"
    blocked -> if (matches.size == 1) "Auf einer Sperrliste" else "Auf ${matches.size} Sperrlisten"
    else -> "Auf keiner aktiven Sperrliste"
}

@Composable
private fun DomainRules(domain: String, refresh: Int, vpnActive: Boolean) {
    val context = LocalContext.current
    val revision by Blocklist.ruleRevision.collectAsState()
    val choices = remember { WireDnsMessage.filterTypes() }
    var type by remember(domain) { mutableIntStateOf(1) }
    var choose by remember { mutableStateOf(false) }
    var result by remember(domain, revision, type) { mutableStateOf<FilterDecision?>(null) }
    LaunchedEffect(domain, revision, refresh, type) {
        delay(150)
        while (true) {
            val decision = withContext(Dispatchers.IO) {
                Blocklist.ensureLoaded(context)
                Blocklist.inspect(domain, type)
            }
            result = decision
            val expiry = decision.temporaryUntil ?: break
            val remaining = expiry - android.os.SystemClock.elapsedRealtime()
            delay(remaining)
        }
    }
    val decision = result ?: return
    val scheme = MaterialTheme.colorScheme
    val highlight = decision.blocked && vpnActive
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(
        containerColor = if (highlight) scheme.errorContainer else scheme.surfaceContainerHigh
    )) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Aktuelle Regeln · $domain", style = MaterialTheme.typography.labelLarge)
            Box {
                TextButton(onClick = { choose = true }) { Text("Abfragetyp · ${WireDnsMessage.typeName(type)} ▾") }
                DropdownMenu(expanded = choose, onDismissRequest = { choose = false }) {
                    choices.forEach { number ->
                        DropdownMenuItem(text = { Text(WireDnsMessage.typeName(number)) }, onClick = {
                            type = number
                            choose = false
                        })
                    }
                }
            }
            Text(decision.ruleLabel(), fontWeight = FontWeight.SemiBold)
            if (decision.available) decision.matches.byListName().forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
            if (decision.blocked) Text(if (vpnActive) "Das DNS-VPN würde diese Abfrage lokal blockieren."
                else "Die Sperre greift erst bei aktivem DNS-VPN.", style = MaterialTheme.typography.bodySmall)
            Text("Lokale Prüfung ohne DNS-Anfrage", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
internal fun QueryHistory(close: () -> Unit) {
    val context = LocalContext.current
    val prefs = remember(context) { Prefs(context) }
    val recording by QueryLog.recordingEnabled.collectAsState()
    var entries by remember { mutableStateOf(QueryLog.history()) }
    var term by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf<QueryStatus?>(null) }
    var expanded by remember { mutableStateOf<Long?>(null) }
    var source by remember(filter, recording) { mutableStateOf<String?>(null) }
    var showLists by remember(filter, recording) { mutableStateOf(false) }
    var limit by remember(term, filter, source) { mutableIntStateOf(25) }
    var refresh by remember { mutableIntStateOf(0) }
    val domain = remember(term) { searchDomain(term) }
    var paused by remember { mutableStateOf(false) }
    val shown = remember(entries, term, filter, source) {
        val search = domain ?: term.trim()
        entries.filter { it.matchesFilter(search, filter, source) }
    }
    val oldestRecent = entries.getOrNull(QueryLog.MAX_ENTRIES - 1)?.id
    val groups = remember(shown, oldestRecent) { groupQueryEntries(shown, oldestRecent) }
    LaunchedEffect(recording, paused, expanded) {
        if (recording && !paused && expanded == null) QueryLog.changes().collect { entries = QueryLog.history() }
    }
    AppDialog("DNS-Protokoll", close, "Fertig", close) {
        SettingsSwitchRow("Anfragen aufzeichnen", recording, {
            prefs.setQueryRecording(it)
            expanded = null
            paused = false
            entries = QueryLog.history()
        }, summary = "Im Arbeitsspeicher bleiben 500 Anfragen und die letzte Sperre für bis zu 500 Domains aus den letzten 2.000 Anfragen. Ausschalten löscht beides.")
        if (!recording) return@AppDialog
        val active by DohVpnService.active.collectAsState()
        if (active == null) Text("VPN inaktiv · nur Anfragen im lokalen DNS-VPN werden erfasst.")
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(term, { term = it; expanded = null }, Modifier.weight(1f), singleLine = true,
                label = { Text("Domain, Liste oder Typ") }, leadingIcon = { Icon(Icons.Outlined.Search, null) })
            IconButton(onClick = { entries = QueryLog.history(); expanded = null; refresh++ }) {
                Icon(Icons.Outlined.Refresh, "Aktualisieren")
            }
        }
        if (domain != null) DomainRules(domain, refresh, active != null)
        Text("Aufgezeichnete Anfragen", style = MaterialTheme.typography.titleSmall)
        Text("Antippen: Details · Lange drücken: Domain kopieren", style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            (listOf<QueryStatus?>(null, QueryStatus.BLOCKED, QueryStatus.OK, QueryStatus.CACHED, QueryStatus.FAILED)).forEach { option ->
                FilterChip(filter == option, { filter = option; expanded = null }, { Text(option?.label() ?: "Alle") })
            }
        }
        if (filter == QueryStatus.BLOCKED) {
            val names = remember(shown) { shown.blockingLists() }
            if (source != null) {
                TextButton(onClick = { source = null; expanded = null }) { Text("$source · Filter entfernen") }
            } else if (names.isNotEmpty()) {
                TextButton(onClick = { showLists = !showLists }) {
                    Text(if (showLists) "Sperrlisten ausblenden" else "Sperrlisten im Verlauf (${names.size})")
                }
                if (showLists) names.forEach { name ->
                    TextButton(onClick = { source = name; showLists = false; expanded = null }) { Text(name) }
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(if (groups.size > limit) "$limit von ${groups.size} Einträgen · ${shown.size} Anfragen"
                else "${groups.size} Einträge · ${shown.size} Anfragen", Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = { paused = !paused; expanded = null }) { Text(if (paused) "Live fortsetzen" else "Pausieren") }
            IconButton(onClick = { QueryLog.clear(); entries = emptyList(); expanded = null; source = null; showLists = false }) {
                Icon(Icons.Outlined.Delete, "Verlauf löschen")
            }
        }
        if (expanded != null && !paused) Text("Live-Ansicht während der Detailansicht angehalten.", style = MaterialTheme.typography.bodySmall)
        if (shown.isEmpty()) Text(when {
            filter == QueryStatus.BLOCKED && entries.isNotEmpty() -> "Keine passende lokale Sperre im gespeicherten Verlauf."
            entries.isEmpty() -> "Noch keine Anfragen aufgezeichnet."
            else -> "Keine passenden Anfragen im Verlauf."
        })
        groups.take(limit).forEach { group ->
            key(group.newest.id) {
                QueryRow(group, expanded == group.newest.id) {
                    expanded = if (expanded == group.newest.id) null else group.newest.id
                }
            }
        }
        if (limit < groups.size) TextButton(onClick = { limit += 25 }) { Text("Weitere Anfragen") }
    }
}

/** Copies a domain name; Android 13+ shows its own clipboard confirmation. */
internal fun copyDomain(context: android.content.Context, domain: String) {
    val clipboard = context.getSystemService(android.content.ClipboardManager::class.java) ?: return
    clipboard.setPrimaryClip(android.content.ClipData.newPlainText("Domain", domain))
    if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.TIRAMISU)
        android.widget.Toast.makeText(context, "Kopiert: $domain", android.widget.Toast.LENGTH_SHORT).show()
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun QueryRow(group: QueryHistoryGroup, open: Boolean, toggle: () -> Unit) {
    val entry = group.newest
    val older = group.older
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val scheme = MaterialTheme.colorScheme
    val color = when (entry.status) {
        QueryStatus.BLOCKED -> scheme.error
        QueryStatus.CACHED -> scheme.tertiary
        QueryStatus.FAILED -> scheme.onSurfaceVariant
        QueryStatus.OK -> scheme.primary
    }
    val stamp = remember(entry.time, older) {
        val format = if (older) DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM)
            else DateFormat.getTimeInstance(DateFormat.MEDIUM)
        format.format(Date(entry.time))
    }
    Card(Modifier.fillMaxWidth()) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            Spacer(Modifier.width(4.dp).fillMaxHeight().background(color))
            Column(Modifier.weight(1f)) {
                val haptic = LocalHapticFeedback.current
                Column(Modifier.fillMaxWidth().combinedClickable(
                    onClickLabel = if (open) "Schließen" else "Details",
                    onLongClickLabel = "Domain kopieren",
                    onLongClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        copyDomain(context, entry.domain)
                    },
                    onClick = toggle,
                ).padding(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(entry.domain, Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                        if (group.entries.size == 1)
                            Text(WireDnsMessage.typeName(entry.type), style = MaterialTheme.typography.labelMedium)
                        Icon(if (open) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, if (open) "Schließen" else "Details")
                    }
                    Text("${if (entry.status == QueryStatus.OK) entry.resolver else entry.status.label()} · $stamp", color = color, style = MaterialTheme.typography.labelMedium)
                    if (group.entries.size > 1) Text(
                        group.types.joinToString(" · ") { WireDnsMessage.typeName(it) } +
                            " · ${group.entries.size} DNS-Anfragen", style = MaterialTheme.typography.labelMedium)
                    if (older) Text("Letzte Sperre dieser Domain · älterer Eintrag", style = MaterialTheme.typography.bodySmall)
                    if (!open && entry.status == QueryStatus.BLOCKED && entry.sources.isNotEmpty()) {
                        Text(if (entry.sources.size == 1) "Sperrliste" else "Sperrlisten", style = MaterialTheme.typography.labelMedium, color = color)
                        Text(entry.sources.byListName().joinToString(" · "), style = MaterialTheme.typography.bodySmall)
                    }
                }
                if (open) Column(Modifier.padding(start = 12.dp, end = 12.dp, bottom = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    HorizontalDivider()
                    if (entry.status == QueryStatus.BLOCKED && entry.sources.size > 2) {
                        Text("Blockiert durch ${entry.sources.size} Listen", color = color)
                        entry.sources.byListName().forEach { Text("• $it") }
                    } else Text(entry.description(), color = color)
                    if (entry.status == QueryStatus.BLOCKED) Text("Lokal beantwortet · nicht weitergeleitet")
                    else if (entry.status == QueryStatus.OK) Text("Lokal nicht gesperrt. Filterdetails des DNS-Anbieters sind hier nicht verfügbar.")
                    group.entries.forEach { query ->
                        val code = when (query.rcode) {
                            0 -> if (query.status == QueryStatus.BLOCKED) "NODATA" else "NOERROR"
                            2 -> "SERVFAIL"
                            3 -> "NXDOMAIN"
                            null -> "Keine Antwort"
                            else -> "RCODE ${query.rcode}"
                        }
                        val type = if (group.entries.size > 1) "${WireDnsMessage.typeName(query.type)} · " else ""
                        Text("$type$code · ${query.latencyMs} ms", style = MaterialTheme.typography.bodySmall)
                    }
                    Companies.of(entry.domain)?.let { Text("Anbieter · ${it.label}") }
                    if (entry.status == QueryStatus.BLOCKED) {
                        var action by remember { mutableStateOf("") }
                        if (action.isEmpty()) {
                            TextButton(onClick = {
                                action = if (Blocklist.allowFor(entry.domain, 5)) "5 Minuten erlaubt" else "Domain prüfen"
                            }) { Text("5 Minuten erlauben") }
                            TextButton(onClick = {
                                scope.launch {
                                    action = if (withContext(Dispatchers.IO) { Blocklist.addAllowed(context, entry.domain) })
                                        "Dauerhaft erlaubt" else "Ausnahmen prüfen"
                                }
                            }) { Text("Dauerhaft erlauben") }
                        } else Text(action)
                    }
                }
            }
        }
    }
}
