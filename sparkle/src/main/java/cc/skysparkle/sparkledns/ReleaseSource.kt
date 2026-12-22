package cc.skysparkle.sparkledns

import android.content.Context
import okhttp3.Request
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.net.Proxy
import java.util.concurrent.TimeUnit

/** The credential is sent only to this repository's API, never to a URL from metadata. */
class ReleaseSource(private val context: Context, private val repository: String, private val token: String?, private val guard: TransferGuard) {
    init { require(isValidRepository(repository)) }

    companion object {
        fun isValidRepository(value: String): Boolean =
            value.matches(Regex("[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")) &&
                value.substringAfter('/') !in setOf(".", "..")
    }

    private val client = Http.client.newBuilder().dns(ListDns(context)).proxy(Proxy.NO_PROXY)
        .followRedirects(false).followSslRedirects(false).callTimeout(120, TimeUnit.SECONDS).build()

    fun metadata(): String = java.io.ByteArrayOutputStream().use {
        fetch("latest.sig?ref=quicktile-updates", 16384, it)
        it.toString("UTF-8")
    }

    fun download(commit: String, version: String, destination: File) {
        require(commit.matches(Regex("[0-9a-f]{40}")) && version.matches(Regex("[0-9]+[.][0-9]+[.][0-9]+")))
        destination.outputStream().use { fetch("QuickTile-$version.apk?ref=$commit", 64 * 1024 * 1024, it) }
    }

    private fun fetch(path: String, limit: Int, out: OutputStream) {
        val request = Request.Builder()
            .url("https://api.github.com/repos/$repository/contents/$path")
            .header("Accept", "application/vnd.github.raw+json")
            .apply { if (token != null) header("Authorization", "Bearer $token") }.build()
        val call = client.newCall(request)
        guard.run(context, call) {
            call.execute().use { response ->
                if (response.code != 200) throw IOException("GitHub HTTP ${response.code}")
                val input = response.body.byteStream()
                val buffer = ByteArray(32768)
                var total = 0
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    guard.checkActive()
                    total += n
                    if (total > limit) throw IOException("Size limit")
                    out.write(buffer, 0, n)
                }
                guard.checkActive()
            }
        }
    }
}
