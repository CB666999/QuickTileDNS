package cc.skysparkle.sparkledns

import android.content.Context
import androidx.core.content.edit

enum class DnsTransport { DOT, DOH }

class Prefs(context: Context) {
    private val sp = context.applicationContext.getSharedPreferences("doh", Context.MODE_PRIVATE)

    // Read before Android starts any VPN session, even on a headless tile or boot start.
    // Versions through 2.4.0 held the switch only in RAM. No history belongs in prefs.
    fun restoreQueryRecording() {
        QueryLog.enableRecording(sp.getBoolean(KEY_QUERY_RECORDING, true))
    }

    fun setQueryRecording(enabled: Boolean) {
        sp.edit { putBoolean(KEY_QUERY_RECORDING, enabled) }
        QueryLog.enableRecording(enabled)
    }

    var updateInterval: UpdateInterval
        get() = UpdateInterval.entries.getOrNull(sp.getInt(KEY_UPDATE_INTERVAL, UpdateInterval.DAILY.ordinal))
            ?: UpdateInterval.DAILY
        set(value) = sp.edit { putInt(KEY_UPDATE_INTERVAL, value.ordinal) }

    var charging: Boolean
        get() = sp.getBoolean("charging", false)
        set(value) = sp.edit { putBoolean("charging", value) }

    var wifi: Boolean
        get() = sp.getBoolean("wifi", false)
        set(value) = sp.edit { putBoolean("wifi", value) }

    var boot: Boolean
        get() = sp.getBoolean("boot", true)
        set(value) = sp.edit { putBoolean("boot", value) }

    fun label(url: String) = sp.getString("label:$url", null)
    fun rename(url: String, name: String) {
        sp.edit { putString("label:$url", name.trim().take(80).ifBlank { null }) }
    }

    var updateWifiOnly: Boolean
        get() = sp.getBoolean(KEY_UPDATE_WIFI_ONLY, true)
        set(value) = sp.edit { putBoolean(KEY_UPDATE_WIFI_ONLY, value) }

    // Existing installations may only have the legacy NextDNS code.
    var quickTileNextDnsProfile: String
        get() = sp.getString("quicktile_nextdns_profile", "").orEmpty()
        set(value) = sp.edit {
            remove("selected_resolver")
            putString("quicktile_nextdns_profile", value)
        }

    fun select(host: String) = sp.edit {
        putString("selected_resolver", host)
        putString("quicktile_nextdns_profile", ResolverCatalog.profile(host).orEmpty())
    }

    fun httpsProvider(host: String): DohProvider? {
        ResolverCatalog.standard(host)?.let { return it }
        if (!ResolverCatalog.valid(host)) return null
        val key = ResolverCatalog.key(host)
        return ResolverCatalog.custom(host, sp.getString("endpoint:$key", "").orEmpty(),
            sp.getString("bootstrap:$key", "").orEmpty())
    }

    fun transportChoice(host: String): DnsTransport? =
        sp.getString("transport:${ResolverCatalog.key(host)}", null)?.let { value ->
            DnsTransport.entries.firstOrNull { it.name == value }
        }

    fun setTransport(host: String, transport: DnsTransport): Boolean {
        val candidate = when (transport) {
            DnsTransport.DOT -> ResolverCatalog.dot(host)
            DnsTransport.DOH -> httpsProvider(host)
        }
        if (candidate == null) return false
        return sp.edit().putString("transport:${ResolverCatalog.key(host)}", transport.name).commit()
    }

    /** An explicit hostname shortcut replaces an independent selection, but never deletes it. */
    fun chooseHostnameTransport(host: String, transport: DnsTransport): Boolean {
        val candidate = when (transport) {
            DnsTransport.DOT -> ResolverCatalog.dot(host)
            DnsTransport.DOH -> httpsProvider(host)
        }
        if (candidate == null) return false
        return sp.edit().remove("selected_doh_profile")
            .putString("transport:${ResolverCatalog.key(host)}", transport.name).commit()
    }

    /** Commit the selected hostname and protocol together for a live TUN. */
    fun chooseLiveHostnameTransport(host: String, transport: DnsTransport): Boolean {
        val candidate = if (transport == DnsTransport.DOT) ResolverCatalog.dot(host) else httpsProvider(host)
        if (candidate == null || selectedDohId() != null) return false
        return sp.edit().putString("selected_resolver", host)
            .putString("quicktile_nextdns_profile", ResolverCatalog.profile(host).orEmpty())
            .putString("transport:${ResolverCatalog.key(host)}", transport.name).commit()
    }

    fun restoreLiveHostnameTransport(oldHost: String, changedHost: String, previous: DnsTransport?): Boolean =
        sp.edit().putString("selected_resolver", oldHost)
            .putString("quicktile_nextdns_profile", ResolverCatalog.profile(oldHost).orEmpty())
            .apply {
                val key = "transport:${ResolverCatalog.key(changedHost)}"
                if (previous == null) remove(key) else putString(key, previous.name)
            }.commit()

    fun clearTransportChoice(host: String) {
        sp.edit { remove("transport:${ResolverCatalog.key(host)}") }
    }

    fun provider(host: String): DohProvider? {
        if (!ResolverCatalog.valid(host)) return null
        val key = ResolverCatalog.key(host)
        return when (transportChoice(host)) {
            DnsTransport.DOT -> ResolverCatalog.dot(host)
            DnsTransport.DOH -> httpsProvider(host)
            null -> if (sp.contains("transport:$key")) null
                else if (sp.contains("endpoint:$key")) httpsProvider(host)
                else ResolverCatalog.automatic(host)
        }
    }

    fun resetEndpoint(host: String) {
        val key = ResolverCatalog.key(host)
        sp.edit { remove("endpoint:$key"); remove("bootstrap:$key"); remove("transport:$key") }
    }

    fun configure(host: String, endpoint: String, ips: String = ""): Boolean {
        val server = ResolverCatalog.custom(host, endpoint, ips) ?: return false
        val key = ResolverCatalog.key(host)
        return sp.edit()
            .putString("endpoint:$key", server.url)
            .putString("bootstrap:$key", server.bootstrap.joinToString(","))
            .putString("transport:$key", DnsTransport.DOH.name)
            .commit()
    }

    // Independent DoH profiles are never written to Android's Private DNS hostname.
    fun dohProfiles(): List<CustomServer> = CustomServers.decode(sp.getString("doh_profiles", "").orEmpty())
        // Old independent profiles may contain a manually entered IPv4.
        // Migrate to URL-only configuration; preserve ID, name and endpoint.
        .map { it.copy(bootstrap = "") }
        .filter { ResolverCatalog.independent(it) != null }

    fun selectedDohId(): String? = sp.getString("selected_doh_profile", null)

    fun saveDohProfile(id: String?, name: String, endpoint: String): Boolean =
        saveDohProfileAndSelect(id, name, endpoint) != null

    /** Return the actual persisted identity, not merely the result of a write. */
    fun saveDohProfileAndSelect(id: String?, name: String, endpoint: String): String? = synchronized(profileLock) {
        val entries = dohProfiles()
        if (id != null && entries.none { it.id == id }) return@synchronized null
        val candidate = CustomServer(id ?: java.util.UUID.randomUUID().toString(),
            endpoint.trim(), label = name.trim())
        val validated = ResolverCatalog.independent(candidate) ?: return@synchronized null
        val normalized = candidate.copy(url = validated.url, bootstrap = validated.bootstrap.joinToString(","))
        if (normalized.label.any { it == '\t' || it == '\n' || it == '\r' }) return@synchronized null
        val updated = if (id == null) entries + normalized else entries.map { if (it.id == id) normalized else it }
        val previous = selectedDohId()
        val saved = sp.edit().putString("doh_profiles", CustomServers.encode(updated))
            .putString("selected_doh_profile", normalized.id).commit()
        if (saved && selectedDohId() == normalized.id &&
            dohProfiles().any { it.id == normalized.id && it.url == normalized.url && it.label == normalized.label })
            return@synchronized normalized.id
        // A failed commit can still update the process-local SharedPreferences map.
        sp.edit().putString("doh_profiles", CustomServers.encode(entries)).apply {
            if (previous == null) remove("selected_doh_profile") else putString("selected_doh_profile", previous)
        }.commit()
        null
    }

    fun chooseDohProfile(id: String?): Boolean = synchronized(profileLock) {
        if (id != null && dohProfiles().none { it.id == id }) return@synchronized false
        sp.edit().apply {
            if (id == null) remove("selected_doh_profile") else putString("selected_doh_profile", id)
        }.commit()
    }

    fun deleteDohProfile(id: String): Boolean = synchronized(profileLock) {
        sp.edit().apply {
            putString("doh_profiles", CustomServers.encode(dohProfiles().filterNot { it.id == id }))
            if (selectedDohId() == id) remove("selected_doh_profile")
        }.commit()
    }

    fun selectedDohProvider(): DohProvider? = selectedDohId()?.let { id ->
        dohProfiles().firstOrNull { it.id == id }?.let(ResolverCatalog::independent)
    }

    // A selected but invalid independent profile must not silently fall back.
    fun filterProvider(host: String?): DohProvider? =
        if (selectedDohId() != null) selectedDohProvider() else host?.let(::provider)

    fun resolve(): DohProvider {
        if (selectedDohId() != null) return selectedDohProvider() ?: DohProvider("unset", "DNS", "")
        val host = sp.getString("selected_resolver", null)
        val server = if (host != null) provider(host) else quickTileNextDnsProfile
            .takeIf { it.matches(Regex("[a-fA-F0-9]{6}")) }
            ?.let { provider("$it.dns.nextdns.io") }
        return server ?: DohProvider("unset", "DNS", "")
    }

    private companion object {
        val profileLock = Any()
        const val KEY_QUERY_RECORDING = "query_recording"
        const val KEY_UPDATE_INTERVAL = "update_interval"
        const val KEY_UPDATE_WIFI_ONLY = "update_wifi_only"
    }
}
