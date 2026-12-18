package cc.skysparkle.sparkledns

import android.content.Context
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.util.UUID

data class DohProvider(
    val id: String,
    val name: String,
    val url: String,
    val bootstrap: List<String> = emptyList(),
    val http3: Boolean = false,
    val policy: String? = null,
    val donate: String? = null,
)

val DohProvider.isDot: Boolean get() = id == "dot:$name" && url == "tls://$name:853" && ResolverCatalog.valid(name)
val DohProvider.protocolName: String get() = if (isDot) "DoT" else "DoH"

// A DoH server the user added. The id keeps it selected while its address is edited
data class CustomServer(
    val id: String,
    val url: String = "https://",
    val bootstrap: String = "",
    val http3: Boolean = false,
    val label: String = "",
) {
    val providerId: String get() = CustomServers.PREFIX + id

    // Shown in the list, the notification and the tile: the name the user gave, otherwise the host
    // (empty until the address is valid)
    val name: String get() = label.trim().ifEmpty { url.trim().toHttpUrlOrNull()?.host.orEmpty() }

    fun toProvider() = DohProvider(providerId, name, url.trim(), parseIps(bootstrap), http3)
}

// Custom servers are kept as one line each: id, address, bootstrap IPs, HTTP/3 and name, split by tabs
object CustomServers {
    const val PREFIX = "custom:"

    fun newId(): String = UUID.randomUUID().toString().substring(0, 8)

    fun encode(servers: List<CustomServer>): String = servers.joinToString("\n") { s ->
        listOf(s.id, clean(s.url), clean(s.bootstrap), if (s.http3) "1" else "0", clean(s.label)).joinToString("\t")
    }

    fun decode(text: String): List<CustomServer> = text.lineSequence().mapNotNull { line ->
        val parts = line.split('\t')
        // lines saved by 1.2.0 have no name column
        if (parts.size !in 4..5 || parts[0].isEmpty()) null
        else CustomServer(parts[0], parts[1], parts[2], parts[3] == "1", parts.getOrElse(4) { "" })
    }.toList()

    // Tabs and line breaks would break the format; a pasted address may carry them
    private fun clean(value: String) = value.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
}

fun parseIps(raw: String): List<String> =
    raw.split(',', ';', ' ').map { it.trim() }.filter { it.isNotEmpty() }

fun DohProvider.displayName(context: Context): String =
    if (id.startsWith(CustomServers.PREFIX) && name.isEmpty()) context.getString(R.string.sparkle_custom) else name
