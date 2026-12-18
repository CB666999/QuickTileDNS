package com.rbn.qtsettings.feature.automation.presentation

import android.content.Intent
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.rbn.qtsettings.app.navigation.AppDestination
import com.rbn.qtsettings.app.navigation.AppRoute
import com.rbn.qtsettings.data.DnsHostnameEntry
import com.rbn.qtsettings.platform.permissions.PermissionUtils

/** Feature binding; Android permission/settings actions remain at this boundary. */
@Composable
fun AutomationRoot(
    viewModel: AutomationViewModel,
    ruleEditor: WifiRuleEditorViewModel,
    dnsHostnames: List<DnsHostnameEntry>,
    route: AppRoute,
    onOpen: (AppDestination) -> Unit,
    onEditRule: (String) -> Unit,
    onOpenRuleTarget: () -> Unit,
    onCloseRuleEditor: () -> Unit,
    onBack: () -> Unit
) {
    val vpnDetectionEnabled by viewModel.vpnDetectionEnabled.collectAsStateWithLifecycle()
    val vpnDetectionMode by viewModel.vpnDetectionMode.collectAsStateWithLifecycle()
    val networkTypeDetectionEnabled by viewModel.networkTypeDetectionEnabled.collectAsStateWithLifecycle()
    val networkTypeDetectionMode by viewModel.networkTypeDetectionMode.collectAsStateWithLifecycle()
    val dnsStateOnWifi by viewModel.dnsStateOnWifi.collectAsStateWithLifecycle()
    val dnsHostnameOnWifi by viewModel.dnsHostnameOnWifi.collectAsStateWithLifecycle()
    val wifiNetworkRulesEnabled by viewModel.wifiNetworkRulesEnabled.collectAsStateWithLifecycle()
    val wifiNetworkRules by viewModel.wifiNetworkRules.collectAsStateWithLifecycle()
    val knownWifiNetworks by viewModel.knownWifiNetworks.collectAsStateWithLifecycle()
    val currentWifiNetwork by viewModel.currentWifiNetwork.collectAsStateWithLifecycle()
    val scannedWifiNetworks by viewModel.scannedWifiNetworks.collectAsStateWithLifecycle()
    val isWifiResultsLoading by viewModel.isWifiResultsLoading.collectAsStateWithLifecycle()
    val wifiIdentityAccessState by viewModel.wifiIdentityAccessState.collectAsStateWithLifecycle()
    val hasBackgroundLocationPermission by viewModel.hasBackgroundLocationPermission.collectAsStateWithLifecycle()
    val dnsStateOnMobile by viewModel.dnsStateOnMobile.collectAsStateWithLifecycle()
    val dnsHostnameOnMobile by viewModel.dnsHostnameOnMobile.collectAsStateWithLifecycle()
    val notificationsAllowed by viewModel.notificationsAllowed.collectAsStateWithLifecycle()
    val state = AutomationUiState(
        notificationsAllowed = notificationsAllowed,
        vpnDetectionEnabled = vpnDetectionEnabled,
        vpnDetectionMode = vpnDetectionMode,
        networkTypeDetectionEnabled = networkTypeDetectionEnabled,
        networkTypeDetectionMode = networkTypeDetectionMode,
        dnsStateOnWifi = dnsStateOnWifi,
        dnsHostnameOnWifi = dnsHostnameOnWifi,
        wifiNetworkRulesEnabled = wifiNetworkRulesEnabled,
        wifiNetworkRules = wifiNetworkRules,
        knownWifiNetworks = knownWifiNetworks,
        currentWifiNetwork = currentWifiNetwork,
        scannedWifiNetworks = scannedWifiNetworks,
        isWifiResultsLoading = isWifiResultsLoading,
        wifiIdentityAccessState = wifiIdentityAccessState,
        hasBackgroundLocationPermission = hasBackgroundLocationPermission,
        dnsStateOnMobile = dnsStateOnMobile,
        dnsHostnameOnMobile = dnsHostnameOnMobile
    )
    val context = LocalContext.current
    val choices = dnsHostnames + cc.skysparkle.sparkledns.Prefs(context).dohProfiles().map { profile ->
        DnsHostnameEntry(id = "doh_" + profile.id, name = profile.label + " (DoH)",
            hostname = profile.url, isSelectedForCycle = false, dohProfileId = profile.id)
    }
    var pendingDoh by androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf<Pair<Boolean, String?>?>(null) }
    val consentLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val pending = pendingDoh
        pendingDoh = null
        if (result.resultCode == android.app.Activity.RESULT_OK && pending != null) {
            viewModel.setNetworkDnsTarget(pending.first, com.rbn.qtsettings.utils.Constants.DNS_MODE_DOH, pending.second)
            onBack()
        }
    }
    fun selectTarget(wifi: Boolean, mode: String, host: String?) {
        if (mode == com.rbn.qtsettings.utils.Constants.DNS_MODE_DOH) {
            val consent = android.net.VpnService.prepare(context)
            if (consent != null) {
                pendingDoh = wifi to host
                consentLauncher.launch(consent)
                return
            }
        }
        viewModel.setNetworkDnsTarget(wifi, mode, host)
        onBack()
    }
    val openLocationSettings = {
        runCatching { context.startActivity(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)) }
            .onFailure { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
        Unit
    }
    when (route) {
        AppRoute.DnsWifiTarget -> AutomationDnsTargetRoot(state.dnsStateOnWifi, state.dnsHostnameOnWifi,
            choices, { mode, host ->
                selectTarget(true, mode, host)
            })
        AppRoute.DnsMobileTarget -> AutomationDnsTargetRoot(state.dnsStateOnMobile, state.dnsHostnameOnMobile,
            choices, { mode, host ->
                selectTarget(false, mode, host)
            })
        // The editor spans two entries and neither owns the whole session, so it is seeded here,
        // where the stored rule is at hand and the user actually opens the editor.
        AppRoute.WifiRules -> WifiRulesScreen(state, choices, viewModel::setWifiNetworkRulesEnabled,
            onAddRule = { ruleEditor.startSession(null); onOpen(AppDestination.WifiRule) },
            onEditRule = { id ->
                ruleEditor.startSession(state.wifiNetworkRules.firstOrNull { it.id == id })
                onEditRule(id)
            },
            onRequestPermission = viewModel::launchWifiSsidPermissionRequest,
            onOpenLocationSettings = openLocationSettings,
            onOpenAppPermissionSettings = { PermissionUtils.openAppPermissionSettings(context) })
        is AppRoute.WifiRule -> WifiRuleEditorRoot(route.ruleId, route.targetStep, ruleEditor, state,
            viewModel, choices, openLocationSettings, onOpenRuleTarget, onBack, onCloseRuleEditor)
        else -> {
            val dialogs = rememberAutomationDialogs()
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                AutomationScreen(state, viewModel, choices, { destination ->
                    when (destination) {
                        AutomationDestination.WIFI_TARGET -> onOpen(AppDestination.DnsWifiTarget)
                        AutomationDestination.MOBILE_TARGET -> onOpen(AppDestination.DnsMobileTarget)
                        else -> dialogs.open(destination)
                    }
                },
                    onNotificationAccess = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            viewModel.showOptionalNotificationExplanation()
                        } else {
                            PermissionUtils.openAppPermissionSettings(context)
                        }
                    }, onOpenRules = { onOpen(AppDestination.WifiRules) })
            }
            AutomationDialogsRoot(dialogs, state, viewModel)
        }
    }
}
