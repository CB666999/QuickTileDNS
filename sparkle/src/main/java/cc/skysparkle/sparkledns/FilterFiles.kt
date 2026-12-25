package cc.skysparkle.sparkledns

import android.content.Context
import android.net.Uri
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.json.JSONArray
import org.json.JSONObject

object FilterFiles {
    private const val BASE = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/"
    internal const val SPAM_TLDS = BASE + "adblock/spam-tlds-adblock.txt"
    internal const val ADGUARD = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"

    private fun domains(id: String) = BASE + "wildcard/$id-onlydomains.txt"
    internal val BYPASS = domains("doh-vpn-proxy-bypass")
    // The bypass list also names VPN services. The user's own VPN app must
    // still reach its servers while this tunnel runs (for example right
    // before a Wi-Fi automation hands over to it); removable like any exception.
    internal val BYPASS_DEFAULT_EXCEPTIONS = listOf("surfshark.com", "surfshark.app", "surfshark.net", "surfshark.io")

    val presets = linkedMapOf(
        "HaGeZi PRO++" to domains("pro.plus"),
        "HaGeZi Ultimate" to domains("ultimate"),
        "HaGeZi TIF FULL" to domains("tif"),
        "HaGeZi DynDNS" to domains("dyndns"),
        "HaGeZi Badware Hoster" to domains("hoster"),
        "HaGeZi Spam TLDs" to SPAM_TLDS,
        "HaGeZi DoH/VPN/TOR/Proxy Bypass" to BYPASS,
        "OISD Big" to "https://big.oisd.nl/domainswild2",
        "StevenBlack" to "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "AdGuard DNS" to ADGUARD
    )

    // https://phishing.army/downloads/ identifies both historical files as aliases.
    // Only rewrite exact public links, preserving all other hosts and query strings.
    private const val ARMY = "https://phishing.army/download/phishing-army-domains.txt"
    private val armyAliases = listOf("phishing.army", "www.phishing.army").flatMap { host ->
        listOf("phishing_army_blocklist.txt", "phishing_army_blocklist_extended.txt", "phishing-army-domains.txt")
            .map { "https://$host/download/$it" }
    }.toSet()

    fun source(url: String): String = if (url in armyAliases) ARMY else url

    fun <T> alphabetical(items: Iterable<T>, title: (T) -> String): List<T> {
        val german = java.text.Collator.getInstance(java.util.Locale.GERMAN).apply {
            strength = java.text.Collator.SECONDARY
        }
        return items.sortedWith { a, b -> german.compare(title(a), title(b)) }
    }

    fun valid(url: String): Boolean {
        val parsed = url.toHttpUrlOrNull() ?: return false
        return parsed.isHttps && parsed.username.isEmpty() && parsed.password.isEmpty() &&
            parsed.fragment == null && url.length <= 4096
    }

    fun fileName(context: Context, uri: Uri): String {
        val column = android.provider.OpenableColumns.DISPLAY_NAME
        return runCatching {
            context.contentResolver.query(uri, arrayOf(column), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0)?.trim()?.take(80) else null
            }
        }.getOrNull()?.takeIf { it.isNotBlank() } ?: "Lokale Filterliste"
    }

    fun name(url: String): String {
        if (source(url) == ARMY) return "Phishing Army"
        if (url.startsWith("local:")) return "Lokale Filterliste"
        presets.entries.firstOrNull { it.value == url }?.let { return it.key }
        return url.toHttpUrlOrNull()?.host ?: "Eigene Liste"
    }

    fun read(context: Context, uri: Uri, limit: Int = 4_000_000): String {
        val input = requireNotNull(context.contentResolver.openInputStream(uri))
        return input.bufferedReader().use { reader ->
            val data = StringBuilder()
            val buffer = CharArray(8192)
            while (true) {
                val n = reader.read(buffer)
                if (n < 0) break
                require(data.length + n <= limit)
                data.append(buffer, 0, n)
            }
            data.toString()
        }
    }

    fun export(context: Context, uri: Uri, encode: (String) -> String = { it }) {
        Blocklist.ensureLoaded(context)
        val prefs = Prefs(context)
        val lists = JSONArray()
        val titles = Blocklist.titles.value
        alphabetical(Blocklist.lists.value.filterNot { it.local }) { titles[it.url] ?: name(it.url) }.forEach {
            lists.put(JSONObject().put("url", source(it.url)).put("enabled", it.enabled || (it.pending && it.autoStart)).put("name", prefs.label(it.url)))
        }
        val text = JSONObject().put("format", 1).put("lists", lists)
            .put("allow", JSONArray(Blocklist.allowed.value)).put("block", JSONArray(Blocklist.custom.value))
            .put("interval", prefs.updateInterval.name).put("wifi", prefs.wifi)
            .put("unmetered", prefs.updateWifiOnly).put("charging", prefs.charging)
            .put("boot", prefs.boot)
            .put("doh_fallback", prefs.dohFallback).put("doh_fallback_url", prefs.dohFallbackUrl)
            .put("test_page_guard", prefs.testPageGuard).toString()
        require(text.length <= 4_000_000)
        val output = encode(text)
        requireNotNull(context.contentResolver.openOutputStream(uri, "wt")).bufferedWriter().use { it.write(output) }
    }

    @JvmOverloads fun restore(context: Context, text: String, startApproved: Boolean = false) {
        val root = JSONObject(text)
        require(root.getInt("format") == 1)
        val lists = root.getJSONArray("lists")
        require(lists.length() <= 500)
        val interval = UpdateInterval.valueOf(root.getString("interval"))
        val prefs = Prefs(context)
        val entries = (0 until lists.length()).map {
            val item = lists.getJSONObject(it)
            val url = item.getString("url")
            require(valid(url))
            Triple(url, item.optString("name", ""), item.getBoolean("enabled"))
        }
        fun domains(key: String): List<String> {
            val array = root.getJSONArray(key)
            return (0 until array.length()).map { requireNotNull(BlocklistParser.normalize(array.getString(it))) }
        }
        Blocklist.restore(context, entries, domains("allow"), domains("block"), startApproved)
        prefs.updateInterval = interval
        prefs.wifi = root.optBoolean("wifi")
        prefs.charging = root.optBoolean("charging")
        prefs.updateWifiOnly = root.optBoolean("unmetered", true)
        prefs.boot = root.optBoolean("boot", true)
        prefs.dohFallback = root.optBoolean("doh_fallback", true)
        prefs.testPageGuard = root.optBoolean("test_page_guard", true)
        // An own URL is taken only when it is a valid HTTPS endpoint.
        root.optString("doh_fallback_url", "").takeIf { it.isBlank() || DohFallbackPlan.validOwn(it) != null }
            ?.let { prefs.dohFallbackUrl = it }
        AutoUpdate.apply(context)
        if (startApproved) Blocklist.startDue(context)
    }
}
