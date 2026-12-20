package com.rbn.qtsettings.feature.dns.presentation

import androidx.lifecycle.SavedStateHandle
import cc.skysparkle.sparkledns.DnsTransport
import cc.skysparkle.sparkledns.DohVpnService
import cc.skysparkle.sparkledns.Prefs
import cc.skysparkle.sparkledns.ResolverCatalog
import cc.skysparkle.sparkledns.isDot
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.rbn.qtsettings.R
import com.rbn.qtsettings.feature.dns.domain.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

class DnsSettingsViewModel(
    private val store: DnsSettingsSource,
    private val actions: DnsActions,
    private val autoRevert: DnsAutoRevert,
    private val savedState: SavedStateHandle,
    private val resolverPrefs: Prefs? = null
) : ViewModel() {
    private val mutableState = MutableStateFlow(DnsSettingsState(settings = store.read()))
    val state = mutableState.asStateFlow()
    private val mutableEditor = MutableStateFlow(readEditor())
    val editor = mutableEditor.asStateFlow()
    val pendingDeletion = savedState.getStateFlow<String?>("dns.delete", null)
    private val messages = Channel<DnsMessage>(Channel.BUFFERED)
    val events = messages.receiveAsFlow()
    init {
        refresh()
        viewModelScope.launch { store.state.collect { refresh() } }
        viewModelScope.launch { DohVpnService.active.collect { refresh() } }
        viewModelScope.launch { DohVpnService.status.collect { refresh() } }
    }
    fun refresh() {
        mutableState.update { it.copy(settings = store.read(), active = actions.read(), hasPermission = actions.hasPermission(),
            dohProfiles = resolverPrefs?.dohProfiles().orEmpty(), selectedDohId = resolverPrefs?.selectedDohId(),
            unifiedRows = (store as? com.rbn.qtsettings.feature.dns.data.DnsSettingsStore)?.dnsHostnames?.value.orEmpty(),
            activeResolver = DohVpnService.active.value,
            tunnelStatus = DohVpnService.status.value.takeIf { DohVpnService.startingOrActive }) }
    }
    fun onAction(action: DnsSettingsAction) {
        when (action) {
            is DnsSettingsAction.ToggleOff -> store.setDnsToggleOff(action.value)
            is DnsSettingsAction.ToggleAuto -> store.setDnsToggleAuto(action.value)
            is DnsSettingsAction.Selected -> store.setSelected(action.id, action.value)
            is DnsSettingsAction.ManualOrder -> store.setManualOrder(action.value)
            is DnsSettingsAction.EnableAutoRevert -> store.setDnsEnableAutoRevert(action.value)
            is DnsSettingsAction.RevertDelay -> store.setDnsAutoRevertDelaySeconds(action.value)
            is DnsSettingsAction.RequireUnlock -> store.setDnsRequireUnlock(action.value)
            is DnsSettingsAction.Activate -> {
                val result = actions.set(action.target)
                val message = when (result) {
                    DnsActionResult.Success -> when (action.target) {
                        DnsTarget.Off -> DnsMessage(R.string.shortcut_toast_dns_off)
                        DnsTarget.Automatic -> DnsMessage(R.string.shortcut_toast_dns_auto)
                        is DnsTarget.Hostname -> DnsMessage(R.string.shortcut_toast_dns_hostname, action.name ?: action.target.value)
                    }
                    DnsActionResult.PermissionMissing -> DnsMessage(R.string.toast_permission_not_granted_adb)
                    DnsActionResult.InvalidHostname -> DnsMessage(R.string.error_hostname_value_invalid)
                    else -> DnsMessage(R.string.toast_error_saving_settings)
                }
                messages.trySend(message)
            }
            DnsSettingsAction.Cycle -> {
                val settings = store.read()
                val cycle = actions.cycle(settings)
                messages.trySend(if (cycle.result == DnsActionResult.Success) {
                    armRevert(settings, cycle)
                    activeMessage()
                } else DnsMessage(errorFor(cycle.result)))
            }
            is DnsSettingsAction.Edit -> {
                val provider = store.read().providers.find { it.id == action.id && !it.predefined && it.target.dohProfileId == null }
                if (action.id != null && provider == null) return
                setEditor(withResolver(DnsEditorState(true, provider?.id, provider?.name.orEmpty(), provider?.target?.value.orEmpty())))
            }
            is DnsSettingsAction.EditDoh -> {
                if (DohVpnService.startingOrActive) return
                val profile = resolverPrefs?.dohProfiles()?.find { it.id == action.id }
                if (action.id != null && profile == null) return
                setEditor(DnsEditorState(visible = true, name = profile?.name.orEmpty(),
                    transport = DnsTransport.DOH, dohUrl = profile?.url.orEmpty(),
                    bootstrap = profile?.bootstrap.orEmpty(), standaloneId = profile?.id))
            }
            is DnsSettingsAction.SelectDoh -> {
                if (!DohVpnService.startingOrActive) resolverPrefs?.chooseDohProfile(action.id)
            }
            is DnsSettingsAction.DeleteDoh -> {
                if (!DohVpnService.startingOrActive) resolverPrefs?.deleteDohProfile(action.id)
                store.refreshDohProfiles()
            }
            is DnsSettingsAction.Delete -> savedState["dns.delete"] = action.id
        }
        refresh()
    }
    /** The tile's revert is process-wide, so an in-app cycle gets exactly the same one. */
    private fun armRevert(settings: DnsSettings, cycle: DnsActions.CycleResult) {
        val previous = cycle.previous ?: return
        if (settings.enableAutoRevert && settings.autoRevertDelaySeconds > 0) {
            autoRevert.schedule(previous, cycle.generation, settings.autoRevertDelaySeconds) { _, _ -> refresh() }
        } else {
            autoRevert.cancel()
        }
    }

    /** Named after the applied state rather than the request, which the cycle only knows now. */
    private fun activeMessage(): DnsMessage {
        val active = actions.read()
        val provider = (active as? DnsTarget.Hostname)?.let { target ->
            store.read().providers.find { it.target.value.equals(target.value, ignoreCase = true) }
        }
        return when (active) {
            DnsTarget.Off -> DnsMessage(R.string.shortcut_toast_dns_off)
            DnsTarget.Automatic -> DnsMessage(R.string.shortcut_toast_dns_auto)
            is DnsTarget.Hostname -> DnsMessage(R.string.shortcut_toast_dns_hostname, provider?.name ?: active.value)
            null -> DnsMessage(R.string.toast_error_saving_settings)
        }
    }

    private fun errorFor(result: DnsActionResult) = when (result) {
        DnsActionResult.NoCycleStates -> R.string.toast_no_states_enabled_dns
        DnsActionResult.PermissionMissing -> R.string.toast_permission_not_granted_adb
        DnsActionResult.InvalidHostname -> R.string.toast_hostname_required
        else -> R.string.toast_error_saving_settings
    }

    fun reorder(ids: List<String>): Boolean = store.reorder(ids).also { refresh() }
    fun editName(value: String) = setEditor(editor.value.copy(name = value, nameError = null))
    private fun withResolver(draft: DnsEditorState): DnsEditorState {
        val host = draft.hostname
        val https = resolverPrefs?.httpsProvider(host) ?: ResolverCatalog.standard(host)
        val effective = resolverPrefs?.provider(host) ?: ResolverCatalog.automatic(host)
        return draft.copy(
            transport = if (effective?.isDot == false) DnsTransport.DOH else DnsTransport.DOT,
            transportDirty = false,
            dohUrl = https?.url.orEmpty(),
            bootstrap = https?.bootstrap?.joinToString(", ").orEmpty(),
            transportError = null
        )
    }

    fun editHostname(value: String) {
        val old = editor.value
        val draft = old.copy(hostname = value, hostnameError = null)
        setEditor(if (old.id == null || ResolverCatalog.key(old.hostname) == ResolverCatalog.key(value)) draft else withResolver(draft))
    }

    fun editTransport(value: DnsTransport) {
        if (DohVpnService.startingOrActive) return
        val draft = editor.value
        if (draft.standaloneId != null) return
        setEditor(draft.copy(transport = value, transportDirty = true, transportError = null, hostnameError = null,
            dohUrl = draft.dohUrl.ifBlank {
                if (ResolverCatalog.valid(draft.hostname)) "https://${ResolverCatalog.key(draft.hostname)}/dns-query" else ""
            }))
    }

    fun editDohUrl(value: String) = setEditor(editor.value.copy(dohUrl = value, transportDirty = true, transportError = null))
    fun editBootstrap(value: String) = setEditor(editor.value.copy(bootstrap = value, transportDirty = true, transportError = null))
    fun dismissEditor() = setEditor(DnsEditorState())
    fun saveEditor() {
        val draft = editor.value
        val name = draft.name.trim()
        val hostname = draft.hostname.trim()
        if (draft.standalone) {
            if (name.isBlank()) {
                setEditor(draft.copy(nameError = DnsEditorError.NameEmpty, hostnameError = null))
                return
            }
            if (DohVpnService.startingOrActive) {
                setEditor(draft.copy(transportError = R.string.dns_transport_stop_vpn))
                return
            }
            val savedId = resolverPrefs?.saveDohProfileAndSelect(draft.standaloneId, name, draft.dohUrl)
            if (savedId == null) {
                android.util.Log.w("QtDnsEditor", "stage=profile-save-rejected")
                setEditor(draft.copy(transportError = R.string.doh_profile_invalid))
                return
            }
            store.refreshDohProfiles()
            val profile = resolverPrefs?.dohProfiles()?.firstOrNull { it.id == savedId }
            if (profile == null || store.read().providers.count {
                    it.target.dohProfileId == savedId && it.target.value == profile.url
                } != 1) {
                android.util.Log.w("QtDnsEditor", "stage=profile-row-not-confirmed")
                setEditor(draft.copy(standaloneId = savedId, transportError = R.string.toast_error_saving_settings))
                return
            }
            android.util.Log.i("QtDnsEditor", "stage=profile-saved-and-row-confirmed")
            dismissEditor()
            refresh()
            return
        }
        val validation = validateDnsEditor(name, hostname)
        if (!validation.valid) {
            setEditor(draft.copy(name = name, hostname = hostname, nameError = validation.nameError, hostnameError = validation.hostnameError))
            return
        }
        if (draft.transportDirty || (draft.id == null && resolverPrefs != null)) {
            if (DohVpnService.startingOrActive) {
                setEditor(draft.copy(transportError = R.string.dns_transport_stop_vpn))
                return
            }
            val saved = when {
                draft.transport == DnsTransport.DOH && ResolverCatalog.standard(hostname) == null ->
                    resolverPrefs?.configure(hostname, draft.dohUrl) == true
                else -> resolverPrefs?.setTransport(hostname, draft.transport) == true
            }
            if (!saved) {
                setEditor(draft.copy(transportError = R.string.dns_transport_invalid))
                return
            }
        }
        if (draft.id == null) store.add(name, hostname) else store.edit(draft.id, name, hostname)
        dismissEditor()
        refresh()
    }
    fun confirmDeletion() {
        pendingDeletion.value?.let(store::delete)
        savedState["dns.delete"] = null
        refresh()
    }
    private fun setEditor(value: DnsEditorState) {
        savedState["dns.edit.visible"] = value.visible
        savedState["dns.edit.id"] = value.id
        savedState["dns.edit.name"] = value.name
        savedState["dns.edit.hostname"] = value.hostname
        savedState["dns.edit.nameError"] = value.nameError?.name
        savedState["dns.edit.hostnameError"] = value.hostnameError?.name
        savedState["dns.edit.transport"] = value.transport.name
        savedState["dns.edit.transportDirty"] = value.transportDirty
        savedState["dns.edit.dohUrl"] = value.dohUrl
        savedState["dns.edit.bootstrap"] = value.bootstrap
        savedState["dns.edit.transportError"] = value.transportError
        savedState["dns.edit.standaloneId"] = value.standaloneId
        mutableEditor.value = value
    }
    private fun readEditor() = DnsEditorState(
        savedState["dns.edit.visible"] ?: false,
        savedState["dns.edit.id"],
        savedState["dns.edit.name"] ?: "",
        savedState["dns.edit.hostname"] ?: "",
        savedState.get<String>("dns.edit.nameError")?.let(DnsEditorError::valueOf),
        savedState.get<String>("dns.edit.hostnameError")?.let(DnsEditorError::valueOf),
        savedState.get<String>("dns.edit.transport")?.let { name -> DnsTransport.entries.firstOrNull { it.name == name } } ?: DnsTransport.DOT,
        savedState["dns.edit.transportDirty"] ?: false,
        savedState["dns.edit.dohUrl"] ?: "",
        savedState["dns.edit.bootstrap"] ?: "",
        savedState["dns.edit.transportError"],
        savedState["dns.edit.standaloneId"]
    ).let { if (savedState.get<String>("dns.edit.transport") == null) withResolver(it) else it }
}
