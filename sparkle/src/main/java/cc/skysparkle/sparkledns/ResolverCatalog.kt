package cc.skysparkle.sparkledns

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/** Map Android's strict DoT name to the encrypted transport used inside the VPN. */
object ResolverCatalog {
    private val next = Regex("""(?:[a-z0-9_-]{1,63}\.)?([a-f0-9]{6})\.dns\.nextdns\.io""")
    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    fun key(host: String) = host.trim().lowercase().removeSuffix(".")
    fun profile(host: String) = next.matchEntire(key(host))?.groupValues?.get(1)
    fun valid(host: String): Boolean {
        val name = key(host)
        return profile(host) != null || (name.length <= 253 && '.' in name &&
            name.split('.').all { label.matches(it) } && name.substringAfterLast('.').any { it in 'a'..'z' })
    }

    fun standard(host: String): DohProvider? {
        val name = key(host)
        profile(host)?.let {
            return DohProvider("nextdns", "NextDNS", "https://dns.nextdns.io/$it", listOf("45.90.28.0", "45.90.30.0"))
        }
        fun server(title: String, domain: String, primary: String, secondary: String) =
            DohProvider(name, title, "https://$domain/dns-query", listOf(primary, secondary))
        return when (name) {
            "dns.quad9.net" -> server("Quad9", name, "9.9.9.9", "149.112.112.112")
            "one.one.one.one", "cloudflare-dns.com", "1dot1dot1dot1.cloudflare-dns.com" ->
                server("Cloudflare", "cloudflare-dns.com", "1.1.1.1", "1.0.0.1")
            "dns.adguard-dns.com", "dns.adguard.com" ->
                server("AdGuard", "dns.adguard-dns.com", "94.140.14.14", "94.140.15.15")
            "dns.google" -> server("Google", name, "8.8.8.8", "8.8.4.4")
            else -> null
        }
    }

    fun automatic(host: String): DohProvider? = standard(host) ?: dot(host)

    fun dot(host: String): DohProvider? {
        if (!valid(host)) return null
        val name = key(host)
        return DohProvider("dot:$name", name, "tls://$name:853")
    }

    fun custom(host: String, endpoint: String, addresses: String = ""): DohProvider? {
        if (!valid(host) || standard(host) != null) return null
        return independent(CustomServer(key(host), endpoint, addresses, label = key(host)))
    }

    /** Literal addresses for established HTTPS resolver hostnames, not URL paths.
     * Other hostnames are resolved over protected, authenticated Quad9 HTTPS.
     */
    fun knownHttpsBootstrap(host: String): List<String> = when (key(host)) {
        "dns.nextdns.io" -> listOf("45.90.28.0", "45.90.30.0")
        "dns.quad9.net", "cloudflare-dns.com", "dns.adguard-dns.com", "dns.google" ->
            standard(host)?.bootstrap.orEmpty()
        else -> emptyList()
    }

    /** Validate a DoH-only profile without requiring or inventing a native DoT name. */
    fun independent(server: CustomServer): DohProvider? {
        if (server.id.isBlank() || server.label.isBlank()) return null
        val url = server.url.trim().toHttpUrlOrNull() ?: return null
        if (!url.isHttps || !valid(url.host) || url.username.isNotEmpty() || url.password.isNotEmpty() ||
            url.fragment != null || url.query != null) return null
        val ips = parseIps(server.bootstrap).distinct()
        if (ips.size > 8 || ips.any { ip ->
            val parts = ip.split('.')
            parts.size != 4 || parts.any { part ->
                val octet = part.toIntOrNull()
                octet == null || octet !in 0..255 || octet.toString() != part
            } || parts.first().toInt() !in 1..223 || parts.first() == "127"
        }) return null
        return DohProvider(server.providerId, server.name, url.toString(), ips)
    }
}
