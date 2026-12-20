package com.rbn.qtsettings.platform.dns

import android.content.Context
import android.net.Network
import cc.skysparkle.sparkledns.DnsMessage
import cc.skysparkle.sparkledns.DohClient
import cc.skysparkle.sparkledns.ResolverCatalog
import java.net.Socket
import java.util.UUID

/**
 * Independent proof of real connectivity on the selected physical network.
 * Reuse the production authenticated DoT transport (and its existing encrypted
 * hostname bootstrap), not Android's possibly stalled native DNS resolver.
 * Track every raw socket, including bootstrap sockets, for prompt cancellation.
 */
internal class NativeDotProbe(
    context: Context,
    private val network: Network,
    host: String,
    private val stillCurrent: () -> Boolean,
    private val completed: (Result) -> Unit,
) {
    enum class Result { ANSWER, DNS_ERROR, BOOTSTRAP, TLS, TIMEOUT, IO, CANCELLED, ERROR }

    private val lock = Any()
    private val sockets = mutableSetOf<Socket>()
    private var cancelled = false
    private val client = DohClient(context, requireNotNull(ResolverCatalog.dot(host))) { socket ->
        // Never acquire the bridge lock while holding this object's lock:
        // the main thread may be cancelling the probe.
        if (!stillCurrent()) false
        else synchronized(lock) {
            if (cancelled) false
            else runCatching {
                network.bindSocket(socket)
                sockets.add(socket)
                true
            }.getOrDefault(false)
        }
    }

    fun start() {
        Thread({
            val result = try {
                if (!stillCurrent()) Result.CANCELLED
                else {
                    val question = DnsMessage.buildQuery("qt-native-recovery-${UUID.randomUUID()}.example.org")
                    val answer = client.query(question)
                    if (DnsMessage.rcode(answer) in listOf(0, 3)) Result.ANSWER else Result.DNS_ERROR
                }
            } catch (_: java.net.UnknownHostException) {
                Result.BOOTSTRAP
            } catch (_: javax.net.ssl.SSLException) {
                Result.TLS
            } catch (_: java.io.InterruptedIOException) {
                Result.TIMEOUT
            } catch (_: java.io.IOException) {
                Result.IO
            } catch (_: Exception) {
                Result.ERROR
            } finally {
                runCatching { client.shutdown() }
            }
            cancel()
            completed(result)
        }, "native-dot-recovery").apply { isDaemon = true }.start()
    }

    fun cancel() {
        val closing = synchronized(lock) {
            cancelled = true
            sockets.toList().also { sockets.clear() }
        }
        closing.forEach { runCatching { it.close() } }
    }
}
