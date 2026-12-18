package cc.skysparkle.sparkledns

import android.content.Context
import okhttp3.Credentials
import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Request
import java.net.Proxy
import java.util.concurrent.TimeUnit

enum class DdnsProvider { DUCKDNS, DYNDNS2 }
enum class DdnsOutcome { UPDATED, UNCHANGED, REJECTED, RETRY }

@ConsistentCopyVisibility
data class DdnsTarget private constructor(
    val provider: DdnsProvider,
    val hostname: String,
    val endpoint: String,
    val username: String,
) {
    companion object {
        private const val DUCK = ".duckdns.org"
        private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        private fun validName(name: String) = name.length <= 253 && '.' in name &&
            name.split('.').all { label.matches(it) } && name.substringAfterLast('.').any { it in 'a'..'z' }

        fun parse(provider: DdnsProvider, hostname: String, endpoint: String = "", user: String = ""): DdnsTarget {
            val name = hostname.trim().lowercase().removeSuffix(".")
            if (provider == DdnsProvider.DUCKDNS) {
                val subdomain = name.removeSuffix(DUCK)
                require(label.matches(subdomain))
                return DdnsTarget(provider, subdomain + DUCK, "https://www.duckdns.org/update", "")
            }
            require(validName(name))
            val url = requireNotNull(endpoint.trim().toHttpUrlOrNull())
            require(url.isHttps && url.port == 443 && url.username.isEmpty() && url.password.isEmpty() &&
                url.query == null && url.fragment == null && validName(url.host) && url.encodedPath != "/")
            val login = user.trim()
            require(login.length in 1..128 && login.all { it.code in 33..126 && it != ':' })
            return DdnsTarget(provider, name, url.toString(), login)
        }
    }

    fun validSecret(value: String): Boolean = when (provider) {
        DdnsProvider.DUCKDNS -> value.matches(Regex("[a-zA-Z0-9_-]{16,128}"))
        DdnsProvider.DYNDNS2 -> value.length in 1..256 && value.all { it.code in 32..126 }
    }

    internal fun request(secret: String): Request {
        require(validSecret(secret))
        val url = requireNotNull(endpoint.toHttpUrlOrNull()).newBuilder()
        val request = Request.Builder().header("User-Agent", "QuickTile/2.4 (Android DDNS)")
            .header("Cache-Control", "no-store")
        // Only IPv4 sockets are allowed. The provider detects the public IPv4
        // itself, including a change behind NAT. Never submit the LAN address.
        when (provider) {
            DdnsProvider.DUCKDNS -> {
                require(endpoint == "https://www.duckdns.org/update")
                url.addQueryParameter("domains", hostname.substringBefore('.'))
                    .addQueryParameter("token", secret).addQueryParameter("ip", "")
                    .addQueryParameter("verbose", "true")
            }
            DdnsProvider.DYNDNS2 -> {
                url.addQueryParameter("hostname", hostname)
                request.header("Authorization", Credentials.basic(username, secret))
            }
        }
        return request.url(url.build()).build()
    }
}

internal fun ddnsAnswer(provider: DdnsProvider, code: Int, body: String): DdnsOutcome {
    if (code == 401 || code == 403) return DdnsOutcome.REJECTED
    if (code != 200) return DdnsOutcome.RETRY
    val text = body.trim()
    return when (provider) {
        DdnsProvider.DUCKDNS -> when {
            text == "KO" -> DdnsOutcome.REJECTED
            text.lineSequence().first() != "OK" -> DdnsOutcome.RETRY
            text.lineSequence().last() == "NOCHANGE" -> DdnsOutcome.UNCHANGED
            text == "OK" || text.lineSequence().last() == "UPDATED" -> DdnsOutcome.UPDATED
            else -> DdnsOutcome.RETRY
        }
        DdnsProvider.DYNDNS2 -> when (text.substringBefore(' ')) {
            "good" -> DdnsOutcome.UPDATED
            "nochg" -> DdnsOutcome.UNCHANGED
            "badauth", "nohost", "!yours", "abuse", "badagent", "notfqdn", "numhost" -> DdnsOutcome.REJECTED
            else -> DdnsOutcome.RETRY
        }
    }
}

object DdnsTransport {
    fun update(context: Context, target: DdnsTarget, secret: String, guard: TransferGuard): DdnsOutcome {
        val lookup = ListDns(context)
        val client = Http.client.newBuilder()
            .dns(Dns { name ->
                lookup.lookup(name).filter { !it.isAnyLocalAddress && !it.isLoopbackAddress &&
                    !it.isLinkLocalAddress && !it.isSiteLocalAddress && !it.isMulticastAddress }
                    .ifEmpty { throw java.net.UnknownHostException("No public IPv4") }
            })
            .proxy(Proxy.NO_PROXY).followRedirects(false).followSslRedirects(false)
            .retryOnConnectionFailure(false).callTimeout(25, TimeUnit.SECONDS).build()
        val call = client.newCall(target.request(secret))
        return guard.run(context, call) {
            call.execute().use { response ->
                val source = response.body.source()
                if (source.request(4097)) DdnsOutcome.RETRY
                else ddnsAnswer(target.provider, response.code, source.readUtf8())
            }
        }
    }
}
