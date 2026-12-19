package com.rbn.qtsettings.feature.dns.presentation

import cc.skysparkle.sparkledns.DnsTransport
import cc.skysparkle.sparkledns.CustomServer
import cc.skysparkle.sparkledns.DohProvider
import cc.skysparkle.sparkledns.protocolName
import com.rbn.qtsettings.data.DnsHostnameEntry
import com.rbn.qtsettings.data.DnsHostnamePolicy
import com.rbn.qtsettings.feature.dns.domain.*

data class DnsSettingsState(
    val settings: DnsSettings = DnsSettings(),
    val active: DnsTarget? = null,
    val hasPermission: Boolean = false,
    val dohProfiles: List<CustomServer> = emptyList(),
    val selectedDohId: String? = null,
    val activeResolver: DohProvider? = null,
    val tunnelStatus: String? = null,
    val unifiedRows: List<DnsHostnameEntry> = emptyList()
) {
    // Selection is not evidence that the route is active. The service reports
    // the actual resolver, including independent profiles with native DNS Off.
    val activeDohId: String? get() = dohProfiles.firstOrNull {
        it.id == selectedDohId && it.url == activeResolver?.url
    }?.id

    val activeNativeTarget: DnsTarget? get() = when {
        tunnelStatus != null && activeResolver == null -> null
        activeDohId != null -> null
        activeResolver != null && active !is DnsTarget.Hostname -> null
        else -> active
    }
}

/** Protocol and endpoint are taken from the established tunnel, never a preference. */
internal fun DohProvider.statusName(): String {
    val suffix = " ($protocolName)"
    return if (name.endsWith(suffix, ignoreCase = true)) name else name + suffix
}

data class DnsEditorState(
    val visible: Boolean = false,
    val id: String? = null,
    val name: String = "",
    val hostname: String = "",
    val nameError: DnsEditorError? = null,
    val hostnameError: DnsEditorError? = null,
    val transport: DnsTransport = DnsTransport.DOT,
    val transportDirty: Boolean = false,
    val dohUrl: String = "",
    val bootstrap: String = "",
    val transportError: Int? = null,
    val standaloneId: String? = null
) {
    val standalone: Boolean get() = standaloneId != null || (id == null && transport == DnsTransport.DOH)
}

sealed interface DnsSettingsAction {
    data class ToggleOff(val value: Boolean) : DnsSettingsAction
    data class ToggleAuto(val value: Boolean) : DnsSettingsAction
    data class Selected(val id: String, val value: Boolean) : DnsSettingsAction
    data class ManualOrder(val value: Boolean) : DnsSettingsAction
    data class EnableAutoRevert(val value: Boolean) : DnsSettingsAction
    data class RevertDelay(val value: Int) : DnsSettingsAction
    data class RequireUnlock(val value: Boolean) : DnsSettingsAction
    data class Activate(val target: DnsTarget, val name: String? = null) : DnsSettingsAction
    data object Cycle : DnsSettingsAction
    data class Edit(val id: String?) : DnsSettingsAction
    data class EditDoh(val id: String?) : DnsSettingsAction
    data class SelectDoh(val id: String?) : DnsSettingsAction
    data class DeleteDoh(val id: String) : DnsSettingsAction
    data class Delete(val id: String?) : DnsSettingsAction
}

data class DnsMessage(val resource: Int, val argument: String? = null)

/** Existing row model is retained until #116; resource metadata stays out of domain providers. */
internal fun DnsProvider.toRowEntry() = DnsHostnameEntry(
    id, name, target.value, predefined, selectedForCycle,
    if (predefined) DnsHostnamePolicy.defaultHostnames().find { it.id == id }?.descriptionResId else null, target.dohProfileId
)
