package com.rbn.qtsettings.feature.dns.presentation

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import com.rbn.qtsettings.platform.dns.SparkleBridge
import com.rbn.qtsettings.platform.dns.AndroidDnsSystemGateway
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.automirrored.outlined.Shortcut
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.SettingsEthernet
import androidx.compose.material.icons.outlined.Timer
import androidx.compose.material.icons.outlined.History
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import cc.skysparkle.sparkledns.Blocklist
import cc.skysparkle.sparkledns.Prefs
import cc.skysparkle.sparkledns.QueryLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.graphics.vector.rememberVectorPainter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import com.rbn.qtsettings.R
import com.rbn.qtsettings.app.navigation.AppDestination
import com.rbn.qtsettings.core.designsystem.SettingsGroup
import com.rbn.qtsettings.core.designsystem.SettingsNavigationRow
import com.rbn.qtsettings.core.designsystem.SettingsStatusRow
import com.rbn.qtsettings.core.designsystem.SettingsSwitchRow
import com.rbn.qtsettings.core.designsystem.theme.AppSpacing
import com.rbn.qtsettings.feature.dns.domain.DnsTarget

@Composable
fun DnsSettingsScreen(state: DnsSettingsState, onAction: (DnsSettingsAction) -> Unit, onOpen: (AppDestination) -> Unit, onGrantSettings: (() -> Unit)? = null) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(AppSpacing.sectionGap)) {
        SettingsGroup(items = listOf(0), itemKey = { it }) {
            val status = dnsStatus(state)
            val grant = onGrantSettings.takeUnless { state.hasPermission }
            SettingsStatusRow(
                status.label, status.icon, status = status.hostname,
                stateLabel = stringResource(R.string.status_current_state),
                summary = grant?.let { "Einmalig über Shizuku Zugriff auf geschützte Systemeinstellungen erteilen" },
                actionLabel = if (grant != null) "Systemzugriff erteilen" else stringResource(R.string.status_cycle_action),
                reserveStatusLine = true,
                enabled = state.hasPermission || grant != null,
                onClick = grant ?: { onAction(DnsSettingsAction.Cycle) }
            )
        }
        SettingsGroup(items = listOf(1, 2, 3, 4, 5), itemKey = { it }) { item ->
            when (item) {
                1 -> SettingsNavigationRow(stringResource(R.string.dns_menu_providers), Icons.Outlined.Dns,
                    { onOpen(AppDestination.DnsProviders) }, summary = stringResource(R.string.dns_menu_providers_summary))
                2 -> SettingsNavigationRow(stringResource(R.string.dns_menu_automation), Icons.Outlined.SettingsEthernet,
                    { onOpen(AppDestination.DnsAutomation) }, summary = stringResource(R.string.dns_menu_automation_summary))
                3 -> SettingsNavigationRow(stringResource(R.string.usb_menu_revert), Icons.Outlined.Timer,
                    { onOpen(AppDestination.DnsRevert) }, summary = stringResource(R.string.dns_menu_revert_summary),
                    status = if (state.settings.enableAutoRevert && state.settings.autoRevertDelaySeconds > 0)
                        pluralStringResource(R.plurals.usb_delay_seconds, state.settings.autoRevertDelaySeconds, state.settings.autoRevertDelaySeconds)
                    else stringResource(R.string.off_state))
                4 -> SettingsNavigationRow(
                    stringResource(R.string.shortcut_settings_title), Icons.AutoMirrored.Outlined.Shortcut,
                    { onOpen(AppDestination.ShortcutSettings) },
                    summary = stringResource(R.string.shortcut_menu_summary)
                )
                5 -> SettingsSwitchRow(stringResource(R.string.setting_require_unlock), state.settings.requireUnlock,
                    { onAction(DnsSettingsAction.RequireUnlock(it)) }, summary = stringResource(R.string.setting_require_unlock_desc), icon = Icons.Outlined.Lock)
            }
        }
        LocalFilterSettings(onGrantSettings)
    }
}

private data class DnsStatus(val label: String, val hostname: String?, val icon: Painter)

/** Shows the same state glyph as the tile, so the row never repeats the category icon below it. */
@Composable
private fun dnsStatus(state: DnsSettingsState): DnsStatus {
    val active = state.active
    val icon = dnsIconForTarget(active)
        ?.let { painterResource(it) } ?: rememberVectorPainter(Icons.AutoMirrored.Outlined.HelpOutline)
    val provider = (active as? DnsTarget.Hostname)?.let { target ->
        state.settings.providers.find { it.target.value.equals(target.value, ignoreCase = true) }
    }
    state.activeResolver?.let { resolver ->
        // The native hostname can remain set for recovery while DoH is running.
        val actualIcon = if (state.activeDohId != null || active !is DnsTarget.Hostname)
            painterResource(R.drawable.ic_dns_on) else icon
        return DnsStatus(resolver.statusName(), resolver.url, actualIcon)
    }
    state.tunnelStatus?.let { pending ->
        return DnsStatus("DNS", pending, painterResource(R.drawable.ic_dns_on))
    }
    return when (active) {
        DnsTarget.Off -> DnsStatus(stringResource(R.string.dns_state_off), null, icon)
        DnsTarget.Automatic -> DnsStatus(stringResource(R.string.dns_state_auto), null, icon)
        is DnsTarget.Hostname -> DnsStatus("${provider?.name ?: active.value} (DoT)", active.value, icon)
        null -> DnsStatus(stringResource(R.string.dns_status_unavailable), null, icon)
    }
}

@Composable
internal fun LocalFilterSettings(onGrantSettings: (() -> Unit)? = null) {
    val context = LocalContext.current
    val lists by Blocklist.lists.collectAsState()
    var enabled by remember { mutableStateOf(SparkleBridge.enabled(context)) }
    val active by cc.skysparkle.sparkledns.DohVpnService.active.collectAsState()
    var failure by remember { mutableStateOf(false) }
    fun enableFilters(value: Boolean) {
        val gateway = AndroidDnsSystemGateway(context)
        val current = gateway.read()
        if (!value) {
            // Keep the switch available for retry if Android refused the stop.
            failure = !SparkleBridge.stop(context, reason = "FILTER_SWITCH")
            if (!failure) {
                SparkleBridge.setEnabled(context, false)
                enabled = false
            }
            return
        }
        SparkleBridge.setEnabled(context, true)
        enabled = true
        Blocklist.setEnabled(context, true)
        failure = when {
            Prefs(context).selectedDohId() != null -> !SparkleBridge.startIndependent(context)
            current is DnsTarget.Hostname && Prefs(context).provider(current.value) != null -> !gateway.apply(current)
            else -> false
        }
    }
    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) enableFilters(true) else failure = true
    }
    var resumeAfterGrant by remember { mutableStateOf(false) }
    fun requestFilterStart() {
        val gateway = AndroidDnsSystemGateway(context)
        val independentWithoutNativeStrict = Prefs(context).selectedDohProvider() != null &&
            gateway.read() !is DnsTarget.Hostname
        if (!gateway.hasPermission() && !independentWithoutNativeStrict) {
            if (onGrantSettings != null) {
                resumeAfterGrant = true
                onGrantSettings()
            } else failure = true
            return
        }
        val consent = VpnService.prepare(context)
        if (consent == null) enableFilters(true) else vpnPermission.launch(consent)
    }
    LaunchedEffect(resumeAfterGrant, onGrantSettings == null) {
        if (resumeAfterGrant) {
            if (onGrantSettings == null && AndroidDnsSystemGateway(context).hasPermission()) {
                resumeAfterGrant = false
                requestFilterStart()
            } else {
                kotlinx.coroutines.delay(60_000)
                resumeAfterGrant = false
            }
        }
    }
    val total by Blocklist.total.collectAsState()
    val busy by Blocklist.busy.collectAsState()
    val error by Blocklist.error.collectAsState()
    val recording by QueryLog.recordingEnabled.collectAsState()
    val updatePrefs = remember(context) { Prefs(context) }
    val status by cc.skysparkle.sparkledns.DohVpnService.status.collectAsState()
    val damaged by Blocklist.damaged.collectAsState()
    val restoreFailed by SparkleBridge.restoreFailed.collectAsState()
    val failedLists by Blocklist.failures.collectAsState()
    val custom by Blocklist.custom.collectAsState()
    val allowed by Blocklist.allowed.collectAsState()
    var page by remember { mutableStateOf("") }
    val diagnosis by cc.skysparkle.sparkledns.DnsDiagnosis.view.collectAsState()
    val count = lists.count { it.enabled }
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { Blocklist.ensureLoaded(context) } }
    val items = if (Build.VERSION.SDK_INT >= 37) listOf(0, 10, 1, 8, 9, 2, 3, 4, 6)
        else listOf(0, 1, 8, 9, 2, 3, 4, 6)
    SettingsGroup(items = items, itemKey = { it }) { item ->
        when (item) {
            0 -> SettingsSwitchRow("Lokale Filterlisten", enabled, { value ->
                if (value) requestFilterStart() else {
                    resumeAfterGrant = false
                    enableFilters(false)
                }
            }, enabled = enabled || active == null, summary = when {
                !enabled && active != null -> "DNS-Tunnel wird beendet …"
                restoreFailed -> "Privates DNS prüfen · Wiederherstellung fehlgeschlagen"
                enabled && cc.skysparkle.sparkledns.DohVpnService.startingOrActive && active == null -> status
                damaged -> "Listendaten beschädigt · DNS-Anfragen werden abgewiesen"
                !enabled && onGrantSettings != null -> "Erfordert einmalig Systemzugriff über Shizuku und die separate VPN-Freigabe."
                failure -> "DNS-Wechsel fehlgeschlagen · Berechtigungen prüfen"
                active != null -> status
                enabled -> "VPN inaktiv · DoT-Hostname wählen und unter „System und Sicherung“ verbinden"
                else -> "DNS-over-TLS · mit lokaler VPN-Freigabe"
            }, icon = Icons.Outlined.Dns)
            10 -> LocalNetworkPermissionRow()
            1 -> SettingsNavigationRow("Filterlisten", Icons.Outlined.Dns, { page = "lists" },
                summary = when {
                    busy != null -> "Aktualisierung läuft …"
                    error != null || failedLists.isNotEmpty() -> "Filterlisten prüfen"
                    else -> "$count von ${lists.size} aktiv · ${number(total)} eindeutige Domains"
                })
            8 -> SettingsNavigationRow("DNS-Protokoll", Icons.Outlined.History, { page = "history" },
                summary = when {
                    !recording -> "Aufzeichnung aus"
                    active == null -> "Aufzeichnung ein · wartet auf das DNS-VPN"
                    else -> "Aufzeichnung aktiv · Anfragen und Sperrgründe ansehen"
                })
            9 -> SettingsNavigationRow("Diagnosemodus", Icons.Outlined.History, { page = "diagnosis" },
                summary = if (diagnosis.running) "Messung läuft · Bericht ansehen" else "DNS-Stabilität messen und Bericht speichern")
            2 -> SettingsNavigationRow("Listen automatisch aktualisieren", Icons.Outlined.Timer, { page = "updates" },
                summary = if (page.isEmpty()) updatePrefs.updateInterval.label() else "Zeitplan")
            3 -> SettingsNavigationRow("Eigene Sperrliste", Icons.Outlined.Lock, { page = "block" },
                summary = "${custom.size} Domains · Import und Suche")
            4 -> SettingsNavigationRow("Domain-Ausnahmen", Icons.Outlined.Dns, { page = "allow" },
                summary = "${allowed.size} dauerhaft · auch zeitweise erlauben")
            6 -> SettingsNavigationRow("System und Sicherung", Icons.Outlined.SettingsEthernet, { page = "system" },
                summary = "Verbindung, Shizuku, IPv6, Autostart und Export")
        }
    }
    DdnsSettings()
    val close = { page = "" }
    when (page) {
        "lists" -> FilterLists(close)
        "updates" -> FilterSchedule(close)
        "allow", "block" -> DomainEditor(page == "allow", close)
        "history" -> QueryHistory(close)
        "diagnosis" -> DiagnosisDialog(close)
        "system" -> FilterSystem({ requestFilterStart() }, close, onGrantSettings)
    }
}

/** Android 17 treats a VPN forwarder's LAN sockets like other local sockets.
 * Keep permission optional: public Internet and encrypted DNS must not be
 * gated on it, and only the user may authorize local device access. */
@Composable
private fun LocalNetworkPermissionRow() {
    if (Build.VERSION.SDK_INT < 37) return
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val permission = "android.permission.ACCESS_LOCAL_NETWORK"
    fun permitted() = context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    var granted by remember(context) { mutableStateOf(permitted()) }
    var requestedAndDenied by remember { mutableStateOf(false) }
    val request = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        granted = allowed && permitted()
        requestedAndDenied = !granted
    }
    DisposableEffect(lifecycle, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) granted = permitted()
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    SettingsNavigationRow(
        "Zugriff auf lokales Netzwerk",
        Icons.Outlined.SettingsEthernet,
        {
            if (permitted() || requestedAndDenied) {
                context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.fromParts("package", context.packageName, null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } else request.launch(permission)
        },
        status = if (granted) "Erlaubt" else "Nicht erlaubt",
        summary = "Optional für Router, NAS und andere lokale Geräte im IPv4-Tunnel. Internet und DoT funktionieren auch ohne diese Freigabe."
    )
}
