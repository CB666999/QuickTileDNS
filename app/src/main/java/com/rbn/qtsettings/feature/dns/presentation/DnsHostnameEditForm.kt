package com.rbn.qtsettings.feature.dns.presentation

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.ui.platform.testTag
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import cc.skysparkle.sparkledns.DnsTransport
import cc.skysparkle.sparkledns.DohVpnService
import cc.skysparkle.sparkledns.ResolverCatalog
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.window.DialogProperties
import com.rbn.qtsettings.R
import com.rbn.qtsettings.core.designsystem.AppDialog
import com.rbn.qtsettings.core.designsystem.AppTextField
import com.rbn.qtsettings.feature.dns.domain.DnsEditorError
import com.rbn.qtsettings.feature.dns.presentation.DnsEditorState

private fun DnsEditorError.resource(): Int = when (this) {
    DnsEditorError.NameEmpty -> R.string.error_hostname_name_empty
    DnsEditorError.HostnameEmpty -> R.string.error_hostname_value_empty
    DnsEditorError.HostnameInvalid -> R.string.error_hostname_value_invalid
}

@Composable
fun DnsHostnameEditForm(
    state: DnsEditorState,
    onNameChange: (String) -> Unit,
    onHostnameChange: (String) -> Unit,
    onDismiss: () -> Unit,
    onSave: () -> Unit,
    onTransportChange: ((DnsTransport) -> Unit)? = null,
    onDohUrlChange: (String) -> Unit = {},
    onBootstrapChange: (String) -> Unit = {}
) {
    AppDialog(
        title = stringResource(when {
            state.standalone -> if (state.standaloneId == null) R.string.doh_profile_add else R.string.doh_profile_edit
            state.id == null -> R.string.dns_add_hostname_title
            else -> R.string.dns_edit_hostname_title
        }),
        onDismissRequest = onDismiss,
        confirmLabel = stringResource(R.string.dialog_save), onConfirm = onSave,
        dismissLabel = stringResource(R.string.dialog_cancel),
        properties = DialogProperties(decorFitsSystemWindows = true)
    ) {
        AppTextField(
            value = state.name, onValueChange = onNameChange,
            label = stringResource(R.string.dns_hostname_name_label),
            errorText = state.nameError?.let { stringResource(it.resource()) },
            modifier = Modifier.fillMaxWidth().testTag("dns-editor-name")
        )
        if (!state.standalone) key("native-hostname") { AppTextField(
            value = state.hostname, onValueChange = onHostnameChange,
            label = stringResource(R.string.dns_hostname_value_label),
            errorText = state.hostnameError?.let { stringResource(it.resource()) },
            modifier = Modifier.fillMaxWidth().testTag("dns-editor-hostname")
        ) }
        if (onTransportChange != null) {
            val status by DohVpnService.status.collectAsState()
            val active by DohVpnService.active.collectAsState()
            // Read status as well, so starting/stopping updates the enabled state.
            val editable = active == null && !DohVpnService.startingOrActive && status.isNotEmpty()
            Text(stringResource(R.string.dns_transport_label), style = MaterialTheme.typography.labelLarge)
            FilterChip(selected = state.transport == DnsTransport.DOT, enabled = editable && state.standaloneId == null,
                onClick = { onTransportChange(DnsTransport.DOT) },
                label = { Text("DNS-over-TLS (DoT)") })
            FilterChip(selected = state.transport == DnsTransport.DOH, enabled = editable,
                onClick = { onTransportChange(DnsTransport.DOH) },
                label = { Text("DNS-over-HTTPS (DoH)") })
            if (state.transport == DnsTransport.DOH) {
                val standard = if (state.standalone) null else ResolverCatalog.standard(state.hostname)
                if (standard != null) Text(standard.url, style = MaterialTheme.typography.bodySmall)
                else {
                    key("doh-endpoint") {
                        AppTextField(value = state.dohUrl, onValueChange = onDohUrlChange, enabled = editable,
                            label = stringResource(R.string.dns_transport_url), modifier = Modifier.fillMaxWidth().testTag("dns-editor-doh-url"))
                    }
                    Text(stringResource(R.string.doh_bootstrap_automatic),
                        style = MaterialTheme.typography.bodySmall)
                }
            }
            if (state.standalone) Text(stringResource(if (editable) R.string.doh_profile_hint else R.string.dns_transport_stop_vpn), style = MaterialTheme.typography.bodySmall)
            else Text(stringResource(if (editable) R.string.dns_transport_hint else R.string.dns_transport_stop_vpn),
                style = MaterialTheme.typography.bodySmall)
            state.transportError?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
        }
    }
}
