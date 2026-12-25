package cc.skysparkle.sparkledns

import android.content.Context
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.LinkedBlockingDeque
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

// Android TLS may wrap an established socket reset in SSLException.
// Only a proven I/O loss on an already authenticated stream is retryable, including the first query.
internal fun dotStreamFailure(error: javax.net.ssl.SSLException, @Suppress("UNUSED_PARAMETER") reused: Boolean, phase: String): IOException {
    if ((phase != "REQUEST" && phase != "RESPONSE") ||
        error.javaClass != javax.net.ssl.SSLException::class.java ||
        generateSequence<Throwable>(error) { it.cause }.take(6).any { it is java.security.cert.CertificateException }) return error
    return when (error.cause) {
        is java.net.SocketException, is java.io.EOFException -> IOException("DoT stream disconnected", error)
        else -> error
    }
}

/** Exclusive, bounded lease: a hung connection must not serialize all DNS clients. */
internal class DotConnectionSlots<T : Any>(slots: List<T>) {
    // Reuse the most recently successful/used lane rather than opening every
    // idle TLS connection in round-robin order for sequential requests.
    private val available = LinkedBlockingDeque<T>(slots.size).apply { addAll(slots) }
    fun <R> withSlot(timeoutMs: Long, use: (T) -> R): R {
        if (timeoutMs <= 0) throw SocketTimeoutException("DoT budget exhausted")
        val item = try {
            available.pollFirst(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("DoT lookup interrupted")
        } ?: throw SocketTimeoutException("DoT connection slots busy")
        try {
            return use(item)
        } finally {
            check(available.offerFirst(item))
        }
    }
}

/** RFC 7858: a small number of independently leased authenticated TLS sockets.
 * No sharing of requests on a single stream, protocol downgrade or plain DNS.
 * A single wall-clock budget covers the slot, bootstrap, handshake and reply.
 */
internal const val DOT_CONNECTION_LANES = 24

// Conservative idle reuse limit. Check lazily on the next query; no wakeup,
// keepalive or extra DNS traffic merely to keep old connections alive.
internal const val DOT_MAX_IDLE_MS = 10_000L
// Bootstrap endpoints closed otherwise healthy sockets after ~19–26 seconds.
// Keep bootstrap independent of the ordinary resolver's adaptive policy.
internal const val DOT_BOOTSTRAP_MAX_IDLE_MS = 10_000L

// One policy per ordinary resolver, shared by its TLS lanes. Two reused-stream
// EOF or socket I/O disconnects within two minutes trigger five minutes of stricter lazy retirement.
// No background traffic, scheduled expiry or change to DNS request deadlines.
internal class DotIdlePolicy(
    private val baseMs: Long = DOT_MAX_IDLE_MS,
    private val clock: () -> Long = { TimeUnit.NANOSECONDS.toMillis(System.nanoTime()) },
) {
    private var lastDisconnect: Long? = null
    private var strictUntil: Long? = null

    @Synchronized fun limitMs(): Long =
        if (strictUntil?.let { clock() < it } == true) minOf(baseMs, 5_000L) else baseMs

    // Returns true only when entering strict mode, for bounded diagnostics.
    @Synchronized fun recordReusedEof(): Boolean = recordReusedDisconnect()

    @Synchronized fun recordReusedDisconnect(): Boolean {
        val now = clock()
        val active = strictUntil?.let { now < it } == true
        val recent = lastDisconnect?.let { now - it in 0L..120_000L } == true
        lastDisconnect = now
        if (!active && !recent) return false
        strictUntil = now + 300_000L
        return !active && baseMs > 5_000L
    }

    @Synchronized fun reset() {
        lastDisconnect = null
        strictUntil = null
    }
}
// Two capped attempts fit within the normal 3200 ms first DNS attempt.
// Never extend the caller's remaining end-to-end budget.
internal const val DOT_BOOTSTRAP_ATTEMPT_MS = 1300L
internal fun bootstrapAttemptBudget(remaining: Long): Long = minOf(remaining, DOT_BOOTSTRAP_ATTEMPT_MS)

// Only the two public, fixed Quad9 addresses may be identified in diagnostics.
internal fun bootstrapEndpoint(address: InetAddress?): String = when (address?.hostAddress) {
    "9.9.9.9" -> "QUAD9_1"
    "149.112.112.112" -> "QUAD9_2"
    else -> "UNKNOWN"
}

internal data class DotLaneSelection(
    val cached: SSLSocket? = null,
    val retired: Socket? = null,
    val idleMs: Long? = null,
    val ageMs: Long? = null,
    val reason: String? = null,
)

/** Owns one TLS lane. An exclusive pool lease surrounds begin/select/finish.
 * Detaching a stale socket for replacement must not invalidate that lease.
 * Deadline and network-loss callbacks may invalidate it concurrently. */
internal class DotLane(
    private val closed: () -> Boolean,
    private val idleLimitMs: Long = DOT_MAX_IDLE_MS,
    private val clock: () -> Long = android.os.SystemClock::elapsedRealtime,
) {
    private var socket: Socket? = null
    private var owner: Any? = null
    private var invalid = false
    private var attachedAt: Long? = null
    private var lastSuccessAt: Long? = null

    @Synchronized fun begin(token: Any) {
        if (closed()) throw IOException("Closed")
        check(owner == null)
        owner = token
        invalid = false
    }

    @Synchronized fun ensure(token: Any) {
        if (closed() || owner !== token || invalid)
            throw DotLaneInvalidatedException()
    }

    @Synchronized fun isValid(token: Any): Boolean = !closed() && owner === token && !invalid

    @Synchronized fun select(token: Any, forceFresh: Boolean, effectiveIdleLimitMs: Long = idleLimitMs): DotLaneSelection {
        ensure(token)
        val old = socket ?: return DotLaneSelection()
        val now = clock()
        val idle = lastSuccessAt?.let { (now - it).coerceAtLeast(0) }
        val age = attachedAt?.let { (now - it).coerceAtLeast(0) }
        val reason = when {
            forceFresh -> "RETRY_FRESH"
            old !is SSLSocket || old.isClosed || old.isInputShutdown || old.isOutputShutdown -> "NOT_REUSABLE"
            idle == null -> "NOT_REUSABLE"
            idle >= idleLimitMs -> "IDLE_EXPIRED"
            idle >= effectiveIdleLimitMs -> "IDLE_EXPIRED_ADAPTIVE"
            else -> null
        }
        if (reason == null) return DotLaneSelection(cached = old as SSLSocket, idleMs = idle, ageMs = age)
        // The socket is no longer visible to the deadline/network-change callback.
        // Return it for disposal outside the lane monitor. The current lease
        // remains valid, so the caller can attach a fresh authenticated socket.
        socket = null
        attachedAt = null
        lastSuccessAt = null
        return DotLaneSelection(retired = old, idleMs = idle, ageMs = age, reason = reason)
    }

    @Synchronized fun attach(token: Any, value: Socket) {
        try {
            ensure(token)
            socket = value
            attachedAt = clock()
            lastSuccessAt = null
        } catch (e: IOException) {
            runCatching { value.close() }
            throw e
        }
    }

    fun expire(token: Any, onDeadline: () -> Unit = {}) {
        val old = synchronized(this) {
            if (owner !== token || invalid || closed()) return
            // Publish the cause before closing the socket wakes a blocked worker.
            onDeadline()
            detach()
        }
        runCatching { old?.close() }
    }

    @Synchronized fun detachIfAffected(loss: PhysicalPathLoss): Socket? {
        // A not-yet-connected raw socket has no proven source. Let its
        // bounded connect proceed on the surviving route.
        val current = socket ?: return null
        return if (loss.affects(current.localAddress)) detach() else null
    }

    @Synchronized fun detach(): Socket? {
        invalid = true
        val old = socket
        socket = null
        attachedAt = null
        lastSuccessAt = null
        return old
    }

    fun finish(token: Any, success: Boolean) {
        val old = synchronized(this) {
            if (owner !== token) return
            val retired = if (!success || invalid || closed()) detach() else {
                lastSuccessAt = clock()
                null
            }
            owner = null
            retired
        }
        runCatching { old?.close() }
    }
}

internal class DotLaneInvalidatedException : SocketTimeoutException("DoT lane invalidated")

internal enum class DotDnsResponseFault { SHORT, MISMATCH }
internal class DotDnsResponseException(val fault: DotDnsResponseFault) : IOException("Invalid DoT response")

/** Fixed categories only: exception messages may contain private endpoints.
 * Retain the actual I/O cause even when Android wraps it in an SSLException. */
internal fun dotFailureCategory(failure: IOException, deadlineCancelled: Boolean = false): String {
    val causes = generateSequence<Throwable>(failure) { it.cause }.take(6).toList()
    return when {
        failure is DotAdmissionTimeout -> "ADMISSION_TIMEOUT"
        failure is DotEndpointUnavailable -> "ENDPOINT_RECOVERY_DEADLINE"
        failure is DotDnsResponseException -> "DNS_${failure.fault.name}"
        failure is javax.net.ssl.SSLHandshakeException -> "TLS_HANDSHAKE"
        failure is javax.net.ssl.SSLPeerUnverifiedException -> "TLS_PEER"
        causes.any { it is java.security.cert.CertificateException } -> "TLS_CERT"
        deadlineCancelled -> "DEADLINE_CANCELLED"
        failure is DotLaneInvalidatedException -> "LANE_INVALIDATED"
        causes.any { it is SocketTimeoutException } -> "TIMEOUT"
        failure is InterruptedIOException -> "INTERRUPTED"
        failure is java.net.UnknownHostException -> "BOOTSTRAP"
        failure is javax.net.ssl.SSLException -> "TLS"
        causes.any { it is java.net.NoRouteToHostException } -> "NO_ROUTE"
        causes.any { it is java.net.ConnectException } -> "CONNECT_ERROR"
        causes.any { it is java.io.EOFException } -> "EOF"
        causes.any { it is java.net.SocketException } -> "SOCKET_IO"
        else -> "OTHER_IO"
    }
}

// A caller's deadline is not a measurement of endpoint health. A query
// that used most of its budget waiting locally can expire in any I/O phase.
// Only independent, explicit socket faults or a full TCP-connect timeout
// on a new path affect endpoint preference and fresh-connect admission.
internal fun dotPathFault(phase: String, cause: String, reused: Boolean,
    fullConnectBudget: Boolean): Boolean {
    if (reused || phase !in setOf("TCP_CONNECT", "TLS_HANDSHAKE", "REQUEST", "RESPONSE")) return false
    return cause in setOf("EOF", "SOCKET_IO", "CONNECT_ERROR", "NO_ROUTE") ||
        (phase == "TCP_CONNECT" && cause == "TIMEOUT" && fullConnectBudget)
}

// Keep retry selection local to the failed query, so concurrent lookups
// cannot rotate it back onto exactly the same endpoint.
internal fun dotRetryCandidates(ips: List<InetAddress>, avoid: InetAddress?): List<InetAddress> =
    if (avoid != null && ips.any { it != avoid }) ips.filter { it != avoid } else ips

internal fun dotTcpConnectBudget(remaining: Int, ordinary: Boolean, retry: Boolean, alternatives: Boolean): Int =
    if (ordinary && !retry) minOf(remaining, if (alternatives) 1800 else 2400) else remaining

internal class DotTransport(
    private val host: String,
    private val protect: (Socket) -> Boolean,
    private val addresses: (Long) -> List<InetAddress>,
    private val port: Int = 853,
    private val diagnosticStage: String = "transport",
    laneCount: Int = DOT_CONNECTION_LANES,
    idleLimitMs: Long = DOT_MAX_IDLE_MS,
) : Transport {
    override val lastProtocol = "DoT"
    @Volatile private var closed = false
    private val next = AtomicInteger()
    // queryDohWithBudget retries on the same thread. Remember only the failed
    // path for that exchange, not a global preference shared by other callers.
    private val failedPath = ThreadLocal<InetAddress>()
    private val adaptiveIdle = if (diagnosticStage == "transport") DotIdlePolicy(idleLimitMs) else null
    private val baseIdleLimitMs = idleLimitMs
    private val lanes = List(laneCount) { DotLane({ closed }, idleLimitMs) }
    private val slots = DotConnectionSlots(lanes)
    private val pressure = if (diagnosticStage == "transport") DotPressure() else null
    private val freshRecovery = if (diagnosticStage == "transport") DotFreshRecovery() else null
    private val endpointHealth = if (diagnosticStage == "transport") DotEndpointHealth() else null
    // Exactly one independent health lane, unused by data requests.
    private val probeLane = DotLane({ closed }, idleLimitMs)
    private val probeSlots = DotConnectionSlots(listOf(probeLane))
    private val handover = Any()
    private var networkGeneration = 0L // guarded by handover

    override fun query(message: ByteArray): ByteArray = query(message, DOH_REQUEST_BUDGET_MS)

    override fun query(message: ByteArray, timeoutMs: Long): ByteArray {
        failedPath.remove()
        return exchange(message, timeoutMs, forceFresh = false)
    }

    override fun retryQuery(message: ByteArray, timeoutMs: Long): ByteArray {
        val previous = failedPath.get()
        failedPath.remove()
        return try { exchange(message, timeoutMs, forceFresh = true, avoid = previous) }
        finally { failedPath.remove() }
    }

    override fun probeQuery(message: ByteArray, timeoutMs: Long, fresh: Boolean): ByteArray {
        val previous = if (fresh) failedPath.get() else null
        failedPath.remove()
        return exchange(message, timeoutMs, forceFresh = fresh, avoid = previous, probe = true)
    }

    private fun exchange(message: ByteArray, timeoutMs: Long, forceFresh: Boolean,
        avoid: InetAddress? = null, probe: Boolean = false): ByteArray {
        if (closed || message.size !in 12..65535) throw IOException("Invalid DoT request")
        if (timeoutMs <= 0) throw SocketTimeoutException("DoT budget exhausted")
        val started = System.nanoTime()
        val deadline = started + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        var phase = "SLOT_WAIT"
        val deadlineCancelled = AtomicBoolean(false)
        var endpoint: InetAddress? = null
        var endpointSlot = "UNKNOWN"
        var connectStarted: Long? = null
        var fullConnectBudget = false
        var pathTicket: DotEndpointHealth.Ticket? = null
        var pathInvalidated = false
        var readStage = "LENGTH"
        var handshakeStarted: Long? = null
        var exchangeGeneration: Long? = null
        var reused = false
        var reusedIdleMs: Long? = null
        var reusedAgeMs: Long? = null
        fun remaining(): Long {
            val left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
            if (left <= 0) throw SocketTimeoutException("DoT budget exhausted")
            return left
        }
        fun socketTimeout() = remaining().coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        var admitted = false
        var freshAdmitted = false
        var freshTicket: DotFreshRecovery.Ticket? = null
        var freshOutcome = DotFreshRecovery.Outcome.OTHER
        return try {
            if (!probe && pressure != null) {
                phase = "ADMISSION"
                pressure.acquire(deadline)
                admitted = true
            }
            phase = "SLOT_WAIT"
            (if (probe) probeSlots else slots).withSlot(remaining()) { lane ->
            val token = Any()
            // A retry may lease a different lane. Force a new TLS connection
            // on that lane without invalidating the rest of the pool.
            synchronized(handover) {
                lane.begin(token)
                exchangeGeneration = networkGeneration
            }
            var success = false
            // A write or a multi-read TLS handshake can exceed a socket's
            // individual SO_TIMEOUT. Close only this leased lane at the deadline.
            val expiry = try {
                // Schedule against the absolute nanosecond deadline, not a rounded
                // millisecond remainder. The active lease alone can mark cancellation.
                deadlineExecutor.schedule(
                    { lane.expire(token) { deadlineCancelled.set(true) } },
                    (deadline - System.nanoTime()).coerceAtLeast(0L), TimeUnit.NANOSECONDS)
            } catch (e: Exception) {
                lane.finish(token, false)
                throw e
            }
            try {
                phase = "SOCKET_REUSE"
                val selection = lane.select(token, forceFresh, adaptiveIdle?.limitMs() ?: baseIdleLimitMs)
                if (endpointHealth != null && selection.cached != null) {
                    pathTicket = endpointHealth.reuse(requireNotNull(selection.cached?.inetAddress))
                }
                selection.retired?.let { old ->
                    runCatching { old.close() }
                    DnsDiagnosis.detail("DoT", "$diagnosticStage-refresh",
                        selection.reason ?: "NOT_REUSABLE", selection.idleMs)
                }
                lane.ensure(token)
                reused = selection.cached != null
                if (reused) {
                    endpoint = selection.cached?.inetAddress
                    endpointSlot = pathTicket?.slot ?: "UNKNOWN"
                    reusedIdleMs = selection.idleMs
                    reusedAgeMs = selection.ageMs
                }
                val tls = selection.cached ?: run {
                    phase = "BOOTSTRAP"
                    val ips = addresses(remaining())
                    lane.ensure(token)
                    if (ips.isEmpty()) throw IOException("No DoT bootstrap")
                    if (!probe && freshRecovery != null) {
                        phase = "FRESH_RECOVERY"
                        freshTicket = freshRecovery.acquire(deadline)
                        lane.ensure(token)
                    }
                    if (!probe && pressure != null) {
                        phase = "FRESH_ADMISSION"
                        pressure.acquire(deadline, newConnection = true)
                        freshAdmitted = true
                        lane.ensure(token)
                    }
                    val offset = Math.floorMod(next.getAndIncrement(), ips.size)
                    val candidates = ips.drop(offset) + ips.take(offset)
                    if (endpointHealth != null) {
                        phase = "ENDPOINT_SELECT"
                        // Health ranks endpoints without waiting on another
                        // data request. The probe bypasses data admission.
                        pathTicket = endpointHealth.acquire(candidates, avoid, deadline, probe)
                        if (pathTicket?.trial == true)
                            DnsDiagnosis.detail("DoT", "endpoint-recovery", "${pathTicket?.slot}:TRIAL")
                        lane.ensure(token)
                    }
                    val target = pathTicket?.address ?: candidates.first()
                    endpoint = target
                    endpointSlot = pathTicket?.slot ?: "SLOT_" + (ips.indexOf(target) + 1)
                    phase = if (endpointHealth == null) "TCP_CONNECT" else "SOCKET_SETUP"
                    val raw = ProtectedSocketFactory(protect).createSocket()
                    lane.attach(token, raw)
                    raw.soTimeout = socketTimeout()
                    // Leave time for the single fresh retry on a different
                    // authenticated IPv4 address. Bootstrap keeps its existing
                    // 1300 ms budget and selection completely unchanged.
                    val connectBudget = dotTcpConnectBudget(socketTimeout(), diagnosticStage == "transport", forceFresh, ips.size > 1)
                    fullConnectBudget = connectBudget >= (if (ips.size > 1) 1800 else 2400)
                    phase = "TCP_CONNECT"
                    connectStarted = System.nanoTime()
                    raw.connect(InetSocketAddress(target, port), connectBudget)
                    if (diagnosticStage == "transport")
                        DnsDiagnosis.detail("DoT", "tcp-connect", "$endpointSlot:OK",
                            TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - (connectStarted ?: started)))
                    phase = "TLS_HANDSHAKE"
                    handshakeStarted = System.nanoTime()
                    val fresh = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                        .createSocket(raw, host, port, true) as SSLSocket
                    lane.attach(token, fresh)
                    fresh.sslParameters = fresh.sslParameters.apply {
                        endpointIdentificationAlgorithm = "HTTPS"
                        serverNames = listOf(SNIHostName(host))
                    }
                    fresh.soTimeout = socketTimeout()
                    fresh.startHandshake()
                    // Handshake admission is not a response-slot limit.
                    // Release as soon as the authenticated channel is ready;
                    // a slow authoritative DNS answer must not stall new TLS.
                    if (freshAdmitted) {
                        freshAdmitted = false
                        pressure?.release(newConnection = true)
                    }
                    if (endpointHealth != null)
                        DnsDiagnosis.detail("DoT", "tls-handshake", "$endpointSlot:OK",
                            handshakeStarted?.let { TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - it) })
                    fresh
                }
                lane.ensure(token)
                tls.soTimeout = socketTimeout()
                phase = "REQUEST"
                val out = DataOutputStream(tls.outputStream)
                if (endpointHealth != null) {
                    // RFC 7858 framing: write the two-byte length and message
                    // together, rather than issuing separate TLS writes.
                    val frame = ByteArray(message.size + 2)
                    frame[0] = (message.size ushr 8).toByte()
                    frame[1] = message.size.toByte()
                    message.copyInto(frame, 2)
                    out.write(frame)
                } else {
                    out.writeShort(message.size)
                    out.write(message)
                }
                out.flush()
                tls.soTimeout = socketTimeout()
                phase = "RESPONSE"
                val input = DataInputStream(tls.inputStream)
                val length = input.readUnsignedShort()
                if (length < 12) throw DotDnsResponseException(DotDnsResponseFault.SHORT)
                readStage = "BODY"
                val answer = ByteArray(length)
                input.readFully(answer)
                readStage = "VALIDATION"
                if (u16(answer, 0) != u16(message, 0) || !DnsMessage.isResponse(answer) ||
                    DnsMessage.question(answer) != DnsMessage.question(message)) throw DotDnsResponseException(DotDnsResponseFault.MISMATCH)
                remaining()
                lane.ensure(token)
                // All validated DNS replies, including SERVFAIL, leave the
                // authenticated stream usable. Only I/O/protocol faults retire it.
                success = true
                freshOutcome = DotFreshRecovery.Outcome.ANSWER
                val restored = synchronized(handover) {
                    if (exchangeGeneration != networkGeneration) false else {
                        pathTicket?.let {
                            if (endpointHealth?.success(it) == true)
                                DnsDiagnosis.detail("DoT", "endpoint-recovery", "${it.slot}:RESTORED")
                        }
                        pressure?.success() == true
                    }
                }
                if (restored) DnsDiagnosis.detail("DoT", "transport-pressure", "RESTORED")
                answer
            } catch (failure: javax.net.ssl.SSLException) {
                throw if (diagnosticStage == "transport" || reused) dotStreamFailure(failure, reused, phase) else failure
            } finally {
                expiry.cancel(false)
                pathInvalidated = !lane.isValid(token) && !deadlineCancelled.get()
                lane.finish(token, success)
            }
        } } catch (failure: IOException) {
            val cause = if (pathInvalidated) "LANE_INVALIDATED" else dotFailureCategory(failure, deadlineCancelled.get())
            if (freshTicket != null && !reused && phase in setOf("REQUEST", "RESPONSE") &&
                cause in setOf("EOF", "SOCKET_IO")) {
                freshOutcome = DotFreshRecovery.Outcome.STREAM_LOSS
            }
            if (failure is DotEndpointUnavailable) {
                DnsDiagnosis.detail("DoT", "endpoint-recovery", "SELECTION_DEADLINE",
                    TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
                throw failure
            }
            if (cause == "ADMISSION_TIMEOUT") {
                if (failure is InterruptedIOException && Thread.currentThread().isInterrupted) throw failure
                DnsDiagnosis.detail("DoT", if (phase == "FRESH_RECOVERY") "fresh-recovery" else "transport-pressure",
                    if (phase == "FRESH_RECOVERY") "WAIT_DEADLINE" else "ADMISSION_DEADLINE",
                    TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
                throw DotAdmissionTimeout()
            }
            val constrained = if (dotPathFault(phase, cause, reused, fullConnectBudget)) {
                synchronized(handover) {
                    if (exchangeGeneration != networkGeneration) false else {
                        pathTicket?.let {
                            if (endpointHealth?.failure(it) == true)
                                DnsDiagnosis.detail("DoT", "endpoint-recovery", "${it.slot}:DEPRIORITIZED")
                        }
                        pressure?.disconnect() == true
                    }
                }
            } else false
            if (constrained) DnsDiagnosis.detail("DoT", "transport-pressure", "LIMIT_FRESH_2")
            val kind = when {
                cause == "DEADLINE_CANCELLED" || cause == "TIMEOUT" -> "TIMEOUT"
                cause == "LANE_INVALIDATED" -> "CANCELLED"
                failure is javax.net.ssl.SSLException -> "TLS"
                failure is java.net.UnknownHostException -> "BOOTSTRAP"
                failure is InterruptedIOException -> "INTERRUPTED"
                else -> "IO"
            }
            val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
            val stricterIdle = if (reused && phase in setOf("REQUEST", "RESPONSE") && cause in setOf("EOF", "SOCKET_IO")) {
                synchronized(handover) {
                    exchangeGeneration == networkGeneration && adaptiveIdle?.recordReusedDisconnect() == true
                }
            } else false
            if (diagnosticStage == "transport" && (!forceFresh || probe) && endpoint != null &&
                cause in setOf("TIMEOUT", "DEADLINE_CANCELLED", "EOF", "SOCKET_IO", "OTHER_IO", "CONNECT_ERROR", "NO_ROUTE"))
                failedPath.set(endpoint)
            if (diagnosticStage == "transport" && phase == "TCP_CONNECT")
                DnsDiagnosis.detail("DoT", "tcp-connect", "$endpointSlot:$cause",
                    connectStarted?.let { TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - it) })
            if (endpointHealth != null && pathTicket != null) {
                DnsDiagnosis.detail("DoT", "endpoint-error", "$endpointSlot:$phase:$cause", elapsed)
                if (phase == "RESPONSE")
                    DnsDiagnosis.detail("DoT", "transport-read-error", "$endpointSlot:$readStage:$cause", elapsed)
            }
            if (stricterIdle) DnsDiagnosis.detail("DoT", "transport-idle-policy", "STRICT_5S", 5000L)
            DnsDiagnosis.detail("DoT", diagnosticStage, "$phase:$kind", elapsed)
            val mode = if (reused) "REUSED" else if (forceFresh) "FRESH_RETRY" else "FIRST"
            val category = "$phase:$cause:$mode" +
                if (diagnosticStage == "bootstrap-transport") ":${bootstrapEndpoint(endpoint)}" else ""
            DnsDiagnosis.detail("DoT", "$diagnosticStage-error", category, elapsed)
            if (diagnosticStage == "bootstrap-transport")
                DnsDiagnosis.detail("DoT", "bootstrap-attempt-budget", bootstrapEndpoint(endpoint), timeoutMs)
            reusedIdleMs?.let { DnsDiagnosis.detail("DoT", "$diagnosticStage-idle", category, it) }
            reusedAgeMs?.let { DnsDiagnosis.detail("DoT", "$diagnosticStage-age", category, it) }
            throw failure
        } finally {
            pathTicket?.let { endpointHealth?.cancel(it) }
            freshTicket?.let { ticket ->
                val change = freshRecovery?.finish(ticket, freshOutcome)
                if (change != null && change != DotFreshRecovery.Change.NONE)
                    DnsDiagnosis.detail("DoT", "fresh-recovery", change.name)
            }
            if (freshAdmitted) pressure?.release(newConnection = true)
            if (admitted) pressure?.release()
        }
    }

    // A retry replaces only its leased connection. Physical loss
    // invalidates only the affected sockets, including in-flight leases.
    override fun networkLost() = networkLost(PhysicalPathLoss.ALL)

    override fun networkLost(loss: PhysicalPathLoss) {
        val old = synchronized(handover) {
            if (loss.all) {
                networkGeneration++
                adaptiveIdle?.reset()
                pressure?.reset()
                freshRecovery?.reset()
                endpointHealth?.reset()
                (lanes + probeLane).mapNotNull { it.detach() }
            } else {
                (lanes + probeLane).mapNotNull { it.detachIfAffected(loss) }
            }
        }
        // Never block the lane/handover monitor while closing.
        old.forEach { socket -> runCatching { socket.close() } }
    }

    override fun shutdown() {
        closed = true
        networkLost()
    }

    private companion object {
        val deadlineExecutor = ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "dot-deadline").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
    }
}

// Bootstrap only the selected resolver hostname through authenticated Quad9 DoT.
// Literal IPv4 for Quad9 avoids recursion. A TTL-correct cache and one bounded
// in-flight lookup per client prevent concurrent TLS lanes from doing the same
// encrypted handshake repeatedly. Never forward a client question here.
internal class DotBootstrap(
    protect: (Socket) -> Boolean,
    private val clock: () -> Long = android.os.SystemClock::elapsedRealtime,
    private val lookupOverride: ((ByteArray, Long) -> ByteArray)? = null,
) {
    private val lock = java.util.concurrent.locks.ReentrantLock(true)
    private val cache = DnsCache(maxEntries = 16, maxBytes = 65536, clock = clock)
    private val networkEpoch = java.util.concurrent.atomic.AtomicLong()
    private val ips = listOf(
        InetAddress.getByAddress(byteArrayOf(9, 9, 9, 9)),
        InetAddress.getByAddress(byteArrayOf(149.toByte(), 112, 112, 112)),
    )
    private val resolver = DotTransport("dns.quad9.net", protect, { ips }, diagnosticStage = "bootstrap-transport", laneCount = 1,
        idleLimitMs = DOT_BOOTSTRAP_MAX_IDLE_MS)
    @Volatile private var closed = false

    fun resolve(host: String, budget: Long): List<InetAddress> {
        if (closed || budget <= 0 || !ResolverCatalog.valid(host)) throw IOException("Invalid DoT bootstrap")
        if (ResolverCatalog.key(host) == "dns.quad9.net") return ips
        val started = System.nanoTime()
        val query = DnsMessage.buildQuery(host)
        fun remaining() = (budget - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)).coerceAtLeast(0)
        cache.get(query)?.let { return listAddresses(query, it) }
        val acquired = try {
            lock.tryLock(remaining(), TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw InterruptedIOException("DoT bootstrap interrupted")
        }
        if (!acquired) throw SocketTimeoutException("DoT bootstrap busy")
        try {
            if (closed || remaining() <= 0) throw SocketTimeoutException("DoT bootstrap deadline")
            cache.get(query)?.let { return listAddresses(query, it) }
            // The leader retries transient failures within the caller's original
            // deadline. Other lanes await the same result rather than immediately
            // returning SERVFAIL for every question after one failed handshake.
            var lastFailure: IOException? = null
            var immediateRetry = true
            var retryAfterTransportFailure = false
            var hadTransportFailure = false
            while (!closed && remaining() > 0) {
                val epoch = networkEpoch.get()
                val answer = try {
                    val attemptBudget = bootstrapAttemptBudget(remaining())
                    lookupOverride?.invoke(query, attemptBudget) ?: if (retryAfterTransportFailure)
                        resolver.retryQuery(query, attemptBudget) else resolver.query(query, attemptBudget)
                } catch (failure: IOException) {
                    if (failure is javax.net.ssl.SSLException || Thread.currentThread().isInterrupted)
                        throw failure
                    lastFailure = failure
                    retryAfterTransportFailure = true
                    hadTransportFailure = true
                    null
                }
                if (answer != null) retryAfterTransportFailure = false
                if (answer != null && !closed && remaining() > 0 && networkEpoch.get() == epoch) {
                    if (DnsMessage.rcode(answer) == DnsMessage.RCODE_SERVFAIL) {
                        lastFailure = IOException("Encrypted bootstrap returned SERVFAIL")
                    } else {
                        // An authenticated negative answer is not a transport failure.
                        val addresses = listAddresses(query, answer)
                        cache.put(query, answer)
                        if (hadTransportFailure) DnsDiagnosis.detail("DoT", "bootstrap-recovery",
                            "RECOVERED", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started))
                        return addresses
                    }
                }
                // One immediate reconnect for a lost bootstrap socket. Keep
                // pacing repeated outages, server failures and expired budgets.
                if (immediateRetry && answer == null && remaining() > 0) {
                    immediateRetry = false
                    continue
                }
                immediateRetry = false
                val pause = minOf(120L, remaining())
                if (closed || pause <= 0) break
                try {
                    Thread.sleep(pause)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw InterruptedIOException("DoT bootstrap interrupted")
                }
            }
            // Timeout stays retryable by the outer DoT transport if its overall
            // request budget still has time. Never fall back to plaintext DNS.
            throw SocketTimeoutException("Encrypted bootstrap recovery deadline").apply {
                lastFailure?.let { initCause(it) }
            }
        } finally { lock.unlock() }
    }

    fun networkLost(loss: PhysicalPathLoss = PhysicalPathLoss.ALL) {
        // A TTL-valid authenticated hostname answer remains usable. Only a
        // complete bearer loss invalidates the whole bootstrap generation.
        if (loss.all) networkEpoch.incrementAndGet()
        resolver.networkLost(loss)
    }

    fun shutdown() {
        closed = true
        networkLost()
        resolver.shutdown()
    }
}

