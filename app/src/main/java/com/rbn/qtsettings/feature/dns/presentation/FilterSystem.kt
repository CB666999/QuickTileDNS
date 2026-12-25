package com.rbn.qtsettings.feature.dns.presentation

import android.content.Context
import androidx.core.net.toUri
import com.rbn.qtsettings.platform.backup.BackupCipher
import com.rbn.qtsettings.feature.settings.presentation.SecureBackupDialog
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.PowerManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.*
import androidx.compose.ui.Modifier
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import cc.skysparkle.sparkledns.*
import com.rbn.qtsettings.core.designsystem.AppDialog
import com.rbn.qtsettings.core.designsystem.SettingsSwitchRow
import com.rbn.qtsettings.platform.dns.AndroidDnsSystemGateway
import com.rbn.qtsettings.platform.dns.SparkleBridge
import com.rbn.qtsettings.platform.permissions.PermissionUtils
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
import java.net.Inet6Address
import kotlinx.coroutines.*

private fun route(context: Context): String {
    val cm = context.getSystemService(ConnectivityManager::class.java) ?: return "Unbekannt"
    val link = cm.getLinkProperties(cm.activeNetwork) ?: return "Kein Netz"
    if (link.dnsServers.none { it.hostAddress == "10.111.222.2" }) return "Keine lokale DNS-Route"
    val ipv6 = link.routes.filter { it.destination.address is Inet6Address }
    val full = link.routes.any { it.isDefaultRoute && it.destination.address is java.net.Inet4Address }
    val ipv4 = if (full) "IPv4-Volltunnel" else "IPv4-Volltunnel fehlt"
    return ipv4 + " · " + when {
        android.os.Build.VERSION.SDK_INT >= 33 && ipv6.any { it.destination.prefixLength == 0 &&
            it.type == android.net.RouteInfo.RTN_UNREACHABLE } -> "IPv6-Standardroute gesperrt"
        link.linkAddresses.any { it.address is Inet6Address } -> "IPv6-Adresse vorhanden"
        else -> "Keine IPv6-Adresse im VPN"
    }
}

@Composable
internal fun FilterSystem(connect: () -> Unit, close: () -> Unit, onGrantSettings: (() -> Unit)? = null) {
    val context = LocalContext.current
    val prefs = remember { Prefs(context) }
    val scope = rememberCoroutineScope()
    val status by DohVpnService.status.collectAsState()
    val active by DohVpnService.active.collectAsState()
    val busy by Blocklist.busy.collectAsState()
    val gateway = remember { AndroidDnsSystemGateway(context) }
    var boot by remember { mutableStateOf(prefs.boot) }
    var dohFallback by remember { mutableStateOf(prefs.dohFallback) }
    var testPageGuard by remember { mutableStateOf(prefs.testPageGuard) }
    var dohFallbackUrl by remember { mutableStateOf(prefs.dohFallbackUrl) }
    var message by remember { mutableStateOf("") }
    var pending by remember { mutableStateOf<android.net.Uri?>(null) }
    var testing by remember { mutableStateOf(false) }
    var secure by remember { mutableStateOf(false) }
    var startLists by remember { mutableStateOf(true) }
    var confirmExport by remember { mutableStateOf(false) }
    if (secure) SecureBackupDialog("Filter", { secure = false }) { file, password, importing ->
        scope.launch {
            message = withContext(Dispatchers.IO) {
                runCatching {
                    val uri = file.toUri()
                    if (importing) {
                        FilterFiles.restore(context, BackupCipher.open(FilterFiles.read(context, uri, 16000100), password, "filters"), startApproved = startLists)
                        "Filter importiert. Listenstatus unter „Filterlisten“ prüfen."
                    } else {
                        FilterFiles.export(context, uri) { BackupCipher.seal(it, password, "filters") }
                        "Verschlüsselt gespeichert"
                    }
                }.getOrDefault("Sicherung fehlgeschlagen. Passwort und Datei prüfen.")
            }
            boot = prefs.boot
            dohFallback = prefs.dohFallback
            dohFallbackUrl = prefs.dohFallbackUrl
        }
    }
    val export = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) scope.launch {
            message = withContext(Dispatchers.IO) {
                runCatching { FilterFiles.export(context, uri); "Sicherung gespeichert" }.getOrDefault("Sicherung fehlgeschlagen")
            }
        }
    }
    val restore = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { pending = it }
    if (confirmExport) AppDialog("Unverschlüsselt exportieren?", { confirmExport = false }, "Exportieren", {
        confirmExport = false
        export.launch("QuickTile-Filter.json")
    }, dismissLabel = "Abbrechen") {
        Text("Die Datei enthält Ausnahmen, Sperren und vollständige URLs mit möglichen Zugangscodes. Für private Listen die verschlüsselte Sicherung verwenden.")
    }
    AppDialog("System und Sicherung", close, "Fertig", close) {
        val current = gateway.read()
        val provider = (current as? DnsTarget.Hostname)?.value
        Text(if (active != null || DohVpnService.startingOrActive) status else if (provider != null) "Privates DNS · DoT konfiguriert" else status,
            style = MaterialTheme.typography.titleMedium)
        Text(provider ?: "Kein fester Anbieter")
        val tunnelOpen = DohVpnService.startingOrActive
        val independent = prefs.selectedDohProvider()
        var saved by remember(provider, independent) { mutableStateOf(prefs.filterProvider(provider)) }
        if (prefs.selectedDohId() != null) {
            Text("Eigenständiges DoH-Profil · " + (independent?.name ?: "Ungültig"),
                style = MaterialTheme.typography.titleMedium)
            Text("Das Profil wird unter „Anbieter“ eingerichtet. Androids Private DNS bleibt separat.")
        } else if (provider != null && ResolverCatalog.valid(provider)) {
            val editable = active == null && !tunnelOpen
            var https by remember(provider) { mutableStateOf(prefs.httpsProvider(provider)) }
            Text("DNS-Protokoll im VPN", style = MaterialTheme.typography.titleMedium)
            fun selectTransport(transport: DnsTransport) {
                if (gateway.read() == current && !DohVpnService.startingOrActive &&
                    prefs.setTransport(provider, transport)) {
                    prefs.select(provider)
                    saved = prefs.provider(provider)
                    message = "Gespeichert · ${saved?.protocolName}"
                } else message = "Anbieter oder VPN-Status prüfen"
            }
            FilterChip(selected = saved?.isDot == true, enabled = editable,
                onClick = { selectTransport(DnsTransport.DOT) },
                label = { Text("DNS-over-TLS (DoT)") })
            FilterChip(selected = saved != null && saved?.isDot == false, enabled = editable && https != null,
                onClick = { selectTransport(DnsTransport.DOH) },
                label = { Text("DNS-over-HTTPS (DoH)") })
            Text("Die Auswahl gilt für den lokalen DNS-Filter und dessen Listenabfragen. Ohne VPN bleibt Androids privates DNS unverändert.")
            if (!editable) Text("Zum Wechseln zuerst den lokalen Filter ausschalten.")
            if (ResolverCatalog.standard(provider) == null) {
                var endpoint by remember(provider) { mutableStateOf(https?.url ?: "https://$provider/dns-query") }
                Text("Eigener DoH-Endpunkt", style = MaterialTheme.typography.titleMedium)
                Text("Für DoH genügt die HTTPS-URL. Die Startadresse wird automatisch über verschlüsseltes DNS ermittelt.")
                OutlinedTextField(endpoint, { endpoint = it }, singleLine = true, enabled = editable,
                    label = { Text("DoH-URL mit Pfad, ohne Zugangsdaten") })
                if (https != null) TextButton(enabled = editable, onClick = {
                    if (gateway.read() == current && !DohVpnService.startingOrActive) {
                        prefs.resetEndpoint(provider)
                        https = null
                        saved = prefs.provider(provider)
                        message = "DoH-Endpunkt entfernt · DoT ausgewählt"
                    }
                }) { Text("DoH-Endpunkt entfernen") }
                val candidate = ResolverCatalog.custom(provider, endpoint)
                if (editable && endpoint.isNotBlank() && candidate == null)
                    Text("Eine gültige HTTPS-Adresse des DoH-Servers angeben.")
                TextButton(onClick = {
                    if (gateway.read() == current && !DohVpnService.startingOrActive &&
                        prefs.configure(provider, endpoint)) {
                        prefs.select(provider)
                        https = prefs.httpsProvider(provider)
                        saved = prefs.provider(provider)
                        message = "Gespeichert · DoH ausgewählt"
                    } else message = "Anbieter und Angaben prüfen"
                }, enabled = editable && candidate != null && (candidate != https || saved?.isDot == true)) {
                    Text("DoH speichern und auswählen")
                }
            }
        }
        Text("VPN-Freigabe · " + if (VpnService.prepare(context) == null) "erteilt" else "ausstehend")
        Text("Systemzugriff · " + if (gateway.hasPermission()) "erteilt" else "fehlt")
        Text("Shizuku · " + when {
            !PermissionUtils.isShizukuAvailableAndReady() -> "inaktiv"
            PermissionUtils.checkShizukuPermission(context) == 0 -> "freigegeben"
            else -> "Freigabe fehlt"
        })
        if (onGrantSettings != null && !gateway.hasPermission()) {
            Text("Shizuku muss laufen. Mit deiner Zustimmung darf QuickTile geschützte Systemeinstellungen ändern. Die Android-VPN-Freigabe bleibt separat.")
            Button(onClick = onGrantSettings) { Text("Systemzugriff über Shizuku erteilen") }
        }
        val power = context.getSystemService(PowerManager::class.java)
        Text("Akkuoptimierung · " + if (power?.isIgnoringBatteryOptimizations(context.packageName) == true) "ausgenommen" else "aktiv")
        Text("Routing · " + route(context))
        TextButton(onClick = connect, enabled = saved != null && !tunnelOpen) {
            Text("DNS-Filter aktivieren")
        }
        TextButton(enabled = active != null && !testing, onClick = {
            testing = true
            scope.launch {
                val ok = withContext(Dispatchers.IO) { DohVpnService.checkConnection() }
                message = if (ok) "DNS-Server antwortet über ${active?.protocolName}" else "Keine erfolgreiche DNS-Antwort"
                testing = false
            }
        }) { Text(if (testing) "Prüfe …" else "${active?.protocolName ?: "DNS"}-Verbindung testen") }
        if (message.isNotEmpty()) Text(message)
        HorizontalDivider()
        SettingsSwitchRow("Nach Neustart verbinden", boot, { boot = it; prefs.boot = it },
            summary = "Nur bei aktivierten Filtern, gültigem DoT- oder DoH-Profil und VPN-Freigabe.")
        HorizontalDivider()
        SettingsSwitchRow("DNS-Testseiten bremsen", testPageGuard, { testPageGuard = it; prefs.testPageGuard = it },
            summary = "Leak- und DNSSEC-Testseiten dürfen höchstens 15 Anfragen pro Sekunde senden und pausieren, " +
                "solange der Anbieter blockt. Schützt vor Sperren, kann aber Testergebnisse verfälschen. " +
                "Für unverfälschte Tests ausschalten. Wirkt ab dem nächsten Verbinden.")
        HorizontalDivider()
        SettingsSwitchRow("DoH-Notfallweg", dohFallback, { dohFallback = it; prefs.dohFallback = it },
            summary = "Fällt DoT aus, fragt die App denselben Anbieter verschlüsselt über HTTPS (Port 443), " +
                "bis DoT wieder antwortet. Nie unverschlüsselt. Wirkt ab dem nächsten Verbinden.")
        if (dohFallback) {
            val ownInvalid = dohFallbackUrl.isNotBlank() && DohFallbackPlan.validOwn(dohFallbackUrl) == null
            OutlinedTextField(dohFallbackUrl, {
                dohFallbackUrl = it.take(512)
                if (it.isBlank() || DohFallbackPlan.validOwn(it) != null) prefs.dohFallbackUrl = it
            }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text("Eigene DoH-Adresse (optional)") },
                placeholder = { Text("leer = automatisch") },
                isError = ownInvalid,
                supportingText = {
                    Text(if (ownInvalid) "Nur https://… auf Port 443, ohne Benutzer, Abfrage oder Fragment. Bis zur Korrektur gilt automatisch."
                        else "Leer: DoH-Adresse des gewählten Anbieters, z. B. https://dns.quad9.net/dns-query.")
                })
        }
        HorizontalDivider()
        MemoryDetails()
        HorizontalDivider()
        Text("Filtersicherung", style = MaterialTheme.typography.titleMedium)
        SettingsSwitchRow("Autostart beim Import", startLists, { startLists = it },
            summary = "Aktiv markierte Listen aus deiner Sicherung automatisch über HTTPS laden. Nur vertraute Sicherungen importieren.")
        TextButton(onClick = { secure = true }, enabled = busy == null) { Text("Verschlüsselte Sicherung") }
        Text("Lokale Dateien bitte separat aufbewahren. Beide Sicherungsformate enthalten nur die Online-Listen und deine Regeln.")
        Text("JSON-Export enthält Listen-URLs, eigene Regeln und Update-Einstellungen im Klartext. Datei vertraulich behandeln. Eigene DoH-Zuordnungen sind nicht enthalten.")
        TextButton(onClick = { confirmExport = true }, enabled = busy == null) { Text("Exportieren") }
        TextButton(onClick = { restore.launch(arrayOf("application/json", "text/plain")) }, enabled = busy == null) { Text("Importieren") }
    }
    pending?.let { uri ->
        AppDialog("Sicherung übernehmen?", { pending = null }, "Importieren", {
            pending = null
            scope.launch {
                message = withContext(Dispatchers.IO) {
                    runCatching {
                        FilterFiles.restore(context, FilterFiles.read(context, uri), startApproved = startLists)
                        "Importiert. Listenstatus unter „Filterlisten“ prüfen."
                    }.getOrDefault("Import fehlgeschlagen")
                }
                boot = prefs.boot
                dohFallback = prefs.dohFallback
                dohFallbackUrl = prefs.dohFallbackUrl
            }
        }, dismissLabel = "Abbrechen") {
            SettingsSwitchRow("Aktive Listen automatisch laden", startLists, { startLists = it },
                summary = "Beachtet die Update-Einstellungen der Sicherung.")
            Text("Nur eigene Sicherungen verwenden. Regeln werden ergänzt, Zeitplan und Autostart übernommen. Nur vertrauenswürdige Listen laden.")
        }
    }
}

@Composable
private fun MemoryDetails() {
    var expanded by remember { mutableStateOf(false) }
    TextButton(onClick = { expanded = !expanded }) {
        Text(if (expanded) "Speicherverbrauch ausblenden" else "Speicherverbrauch anzeigen")
    }
    if (!expanded) return
    val update by FilterMemory.updates.collectAsState()
    val index by FilterMemory.indexing.collectAsState()
    val mapped by FilterMemory.indexBytes.collectAsState()
    var cache by remember { mutableStateOf(DohVpnService.cacheUsage()) }
    LaunchedEffect(Unit) {
        while (isActive) {
            cache = DohVpnService.cacheUsage()
            delay(2000)
        }
    }
    fun size(bytes: Long) = if (bytes < 1048576) "${bytes / 1024} KiB"
        else String.format(java.util.Locale.GERMANY, "%.1f MiB", bytes / 1048576.0)
    Text("App-Speicher · Limit ${size(FilterMemory.heapLimit)}", style = MaterialTheme.typography.titleMedium)
    for ((title, s) in listOf("Listenupdate" to update, "Indexaufbau" to index)) {
        if (s == null) Text("$title · noch keine Messung") else {
            Text("$title · Start ${size(s.start)} · Spitze ${size(s.peak)} · " +
                (if (s.running) "aktuell " else "Ende ") + size(s.end))
            if (s.peak >= FilterMemory.heapLimit * 4 / 5)
                Text("Hohe Speicherauslastung beim Vorgang", color = MaterialTheme.colorScheme.error)
        }
    }
    Text("Aktive Indexdateien · ${size(mapped)}")
    cache?.let {
        Text("DNS-Cache · ${it.entries} Antworten · ${size(it.bytes)} von ${size(it.limit)} · Spitze ${size(it.peak)} · ${it.evictions} verdrängt")
    } ?: Text("DNS-Cache · VPN inaktiv")
    Text("Stichproben des gesamten Java-Heaps seit App-Start. Dateigröße und geschätzte Cache-Daten entsprechen nicht dem gesamten RAM-Verbrauch.", style = MaterialTheme.typography.bodySmall)
}
