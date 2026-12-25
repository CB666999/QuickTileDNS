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
            remove("selected_doh_profile")
            putString("quicktile_nextdns_profile", value)
        }

    fun select(host: String) = sp.edit {
        remove("selected_doh_profile")
        putString("selected_resolver", host)
        putString("quicktile_nextdns_profile", ResolverCatalog.profile(host).orEmpty())
    }

    // DoH preferences are deliberately inactive after the DoT-only migration.
    // Keep legacy storage intact so updating this APK never destroys filters,
    // native hostnames, or archived profile data.
    fun httpsProvider(host: String): DohProvider? = null

    fun transportChoice(host: String): DnsTransport? =
        if (ResolverCatalog.valid(host) && sp.contains("transport:${ResolverCatalog.key(host)}")) DnsTransport.DOT else null

    fun setTransport(host: String, transport: DnsTransport): Boolean =
        transport == DnsTransport.DOT && ResolverCatalog.dot(host) != null &&
            sp.edit().putString("transport:${ResolverCatalog.key(host)}", DnsTransport.DOT.name).commit()

    fun chooseHostnameTransport(host: String, transport: DnsTransport): Boolean =
        transport == DnsTransport.DOT && ResolverCatalog.dot(host) != null &&
            sp.edit().remove("selected_doh_profile")
                .putString("transport:${ResolverCatalog.key(host)}", DnsTransport.DOT.name).commit()

    fun chooseLiveHostnameTransport(host: String, transport: DnsTransport): Boolean =
        transport == DnsTransport.DOT && ResolverCatalog.dot(host) != null &&
            sp.edit().putString("selected_resolver", host)
                .putString("quicktile_nextdns_profile", ResolverCatalog.profile(host).orEmpty())
                .remove("selected_doh_profile")
                .putString("transport:${ResolverCatalog.key(host)}", DnsTransport.DOT.name).commit()

    fun restoreLiveHostnameTransport(oldHost: String, changedHost: String, previous: DnsTransport?): Boolean =
        sp.edit().putString("selected_resolver", oldHost)
            .putString("quicktile_nextdns_profile", ResolverCatalog.profile(oldHost).orEmpty())
            .apply {
                val key = "transport:${ResolverCatalog.key(changedHost)}"
                if (previous == null) remove(key) else putString(key, DnsTransport.DOT.name)
            }.commit()

    fun clearTransportChoice(host: String) {
        sp.edit { remove("transport:${ResolverCatalog.key(host)}") }
    }

    fun provider(host: String): DohProvider? = ResolverCatalog.dot(host)

    fun resetEndpoint(host: String) {
        val key = ResolverCatalog.key(host)
        sp.edit { remove("endpoint:$key"); remove("bootstrap:$key"); remove("transport:$key") }
    }

    // Legacy APIs are retained only for source and saved-state compatibility.
    // An obsolete action cannot select, create or connect a DoH profile.
    fun configure(host: String, endpoint: String, ips: String = ""): Boolean = false
    fun dohProfiles(): List<CustomServer> = emptyList()
    fun selectedDohId(): String? = null
    fun saveDohProfile(id: String?, name: String, endpoint: String): Boolean = false
    fun saveDohProfileAndSelect(id: String?, name: String, endpoint: String): String? = null
    fun chooseDohProfile(id: String?): Boolean =
        id == null && sp.edit().remove("selected_doh_profile").commit()
    fun deleteDohProfile(id: String): Boolean = false
    fun selectedDohProvider(): DohProvider? = null

    fun filterProvider(host: String?): DohProvider? = host?.let(::provider)

    fun resolve(): DohProvider {
        // A retired independent HTTPS selection has no verified TLS hostname.
        // Do not guess its equivalent or silently use an unrelated old provider.
        if (sp.contains("selected_doh_profile")) return DohProvider("unset", "DNS", "")
        val host = sp.getString("selected_resolver", null)
        val server = if (host != null) provider(host) else quickTileNextDnsProfile
            .takeIf { it.matches(Regex("[a-fA-F0-9]{6}")) }
            ?.let { provider("$it.dns.nextdns.io") }
        return server ?: DohProvider("unset", "DNS", "")
    }

    /** DoH to the same resolver while DoT fails. On unless switched off. */
    var dohFallback: Boolean
        get() = sp.getBoolean(KEY_DOH_FALLBACK, true)
        set(value) = sp.edit { putBoolean(KEY_DOH_FALLBACK, value) }

    /** Pace leak/DNSSEC test pages so they cannot trip the resolver's rate limit. On unless switched off. */
    var testPageGuard: Boolean
        get() = sp.getBoolean(KEY_TEST_PAGE_GUARD, true)
        set(value) = sp.edit { putBoolean(KEY_TEST_PAGE_GUARD, value) }

    /** Optional own HTTPS URL for the emergency path; empty means automatic. */
    var dohFallbackUrl: String
        get() = sp.getString(KEY_DOH_FALLBACK_URL, "").orEmpty()
        set(value) = sp.edit { putString(KEY_DOH_FALLBACK_URL, value.trim().take(512)) }

    private companion object {
        const val KEY_DOH_FALLBACK = "doh_fallback"
        const val KEY_TEST_PAGE_GUARD = "test_page_guard"
        const val KEY_DOH_FALLBACK_URL = "doh_fallback_url"
        const val KEY_QUERY_RECORDING = "query_recording"
        const val KEY_UPDATE_INTERVAL = "update_interval"
        const val KEY_UPDATE_WIFI_ONLY = "update_wifi_only"
    }
}
