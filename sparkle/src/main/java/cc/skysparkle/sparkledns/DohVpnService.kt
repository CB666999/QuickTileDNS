package cc.skysparkle.sparkledns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

private const val TUN_ADDRESS = "10.111.222.1"
private const val DNS_ADDRESS = "10.111.222.2"
private const val DNS_IPV4 = 0x0A6FDE02 // 10.111.222.2 in network byte order
private const val MTU = 4096
// A verified full IPv4 route is mandatory before reporting the VPN ready.
private fun fullIpv4Route(links: android.net.LinkProperties?) =
    links != null && links.dnsServers.singleOrNull()?.hostAddress == DNS_ADDRESS &&
        links.routes.any { it.destination.address.hostAddress == DNS_ADDRESS &&
            it.destination.prefixLength == 32 && it.type == android.net.RouteInfo.RTN_UNICAST } &&
        links.routes.any { it.isDefaultRoute && it.destination.address is java.net.Inet4Address &&
            it.type == android.net.RouteInfo.RTN_UNICAST } &&
        links.linkAddresses.none { it.address is java.net.Inet6Address } &&
        links.routes.none { it.destination.address is java.net.Inet6Address &&
            it.type == android.net.RouteInfo.RTN_UNICAST }
// The link stamp deliberately omits unrelated properties (e.g. MTU or
// metering changes). Only a change to the actual default DNS path invalidates
// a pending resolver challenge.
private data class LocalDnsRoute(
    val network: android.net.Network,
    val interfaceName: String?,
    val privateDnsActive: Boolean,
    val privateDnsName: String?,
)

private fun localDnsRoute(cm: android.net.ConnectivityManager?): LocalDnsRoute? = runCatching {
    val manager = cm ?: return@runCatching null
    val network = manager.activeNetwork ?: return@runCatching null
    val caps = manager.getNetworkCapabilities(network) ?: return@runCatching null
    if (!caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) return@runCatching null
    val links = manager.getLinkProperties(network) ?: return@runCatching null
    if (!fullIpv4Route(links) || manager.activeNetwork != network) return@runCatching null
    LocalDnsRoute(network, links.interfaceName, links.isPrivateDnsActive, links.privateDnsServerName)
}.getOrNull()

private const val WORKERS = 16
private const val TAG = "SkysparkleDNS"
private const val CHANNEL_ID = "vpn_status"
private const val NOTIFICATION_ID = 1
// Separate channel with normal importance: losing protection must not go unnoticed
private const val ALERT_CHANNEL_ID = "vpn_alerts"
private const val ALERT_NOTIFICATION_ID = 2
/** Bounded stop reason for the diagnosis report; unknown senders stay UNKNOWN. */
internal fun stopReasonLabel(raw: String?): String =
    raw?.takeIf { it.length in 1..24 && it.all { c -> c in 'A'..'Z' || c == '_' } } ?: "UNKNOWN"

/** The emergency DoH path for a DoT resolver, as configured on the filter settings page. */
internal fun dohFallbackFor(context: android.content.Context, provider: DohProvider): DohProvider? {
    val prefs = Prefs(context)
    return if (provider.isDot && prefs.dohFallback) DohFallbackPlan.provider(provider.name, prefs.dohFallbackUrl) else null
}

// Local failures that happen before or without the filter check never serve stale answers.
private val NO_STALE_REASONS = setOf("INVALID_QUERY", "FILTER_UNAVAILABLE", "LOCAL_QUEUE_FULL")
private const val STALE_CLIENT_TIMEOUT_MS = 1800L
// DoH emergency path: first try while DoT is known down, short try after the
// stale timer, and no attempt with too little time left for a TLS handshake.
private const val DOH_FALLBACK_FIRST_MS = 1500L
private const val DOH_FALLBACK_AFTER_STALE_MS = 1000L
private const val DOH_FALLBACK_MIN_MS = 400L
private const val MAX_BAD_PACKETS = 100
private const val READER_JOIN_MS = 1000L
// Bounded propagation interval, not a validation wait. No delay on revoke/failure.
private const val NATIVE_HANDOVER_MS = 1000L
private const val PRIVATE_DNS_SETTLE_MS = 1800L
private const val ROUTE_CONFIRMATION_TIMEOUT_MS = 30_000L

// Android's resolver retries after 5 s, so an older lookup no longer has anyone waiting for it
internal const val DOH_QUEUE_CAPACITY = 64
// Already-created idle workers may not dequeue anything before an entire
// 200-query burst arrives. Keep the queue itself bounded at that burst size.
internal const val DOT_QUEUE_CAPACITY = 200
internal fun createDnsExecutor(isDoh: Boolean) = java.util.concurrent.ThreadPoolExecutor(
    if (isDoh) WORKERS else DOT_CONNECTION_LANES, if (isDoh) WORKERS else DOT_CONNECTION_LANES,
    0L, java.util.concurrent.TimeUnit.MILLISECONDS,
    java.util.concurrent.ArrayBlockingQueue<Runnable>(if (isDoh) DOH_QUEUE_CAPACITY else DOT_QUEUE_CAPACITY)
)
// Local DNS decisions never wait behind slow HTTPS/TLS requests.
internal const val LOCAL_DNS_QUEUE_CAPACITY = 256
internal fun createLocalDnsExecutor() = java.util.concurrent.ThreadPoolExecutor(
    2, 2, 30L, java.util.concurrent.TimeUnit.SECONDS,
    java.util.concurrent.ArrayBlockingQueue<Runnable>(LOCAL_DNS_QUEUE_CAPACITY)
).apply { allowCoreThreadTimeOut(true) }

internal fun remainingDohBudget(queued: Long, now: Long) =
    (DOH_REQUEST_BUDGET_MS - (now - queued)).coerceAtLeast(0L)

private enum class DnsFailure(val description: String) {
    DEADLINE("DNS-Zeitlimit erreicht"),
    BOOTSTRAP_FAILURE("Verschlüsselter DNS-Verbindungsaufbau fehlgeschlagen"),
    UPSTREAM("Verschlüsselter DNS-Server nicht erreichbar"),
    SERVER_FAILURE("DNS-Serverfehler"),
    TLS_FAILURE("DNS-TLS-Prüfung fehlgeschlagen")
}

private data class DnsHealth(val ok: Boolean, val reason: DnsFailure?)

// Called under the output lock. A single transient write failure is tolerated;
// repeated failures indicate a live-looking TUN that is no longer returning replies.
internal class TunWriteFailures(private val limit: Int = 3) {
    private var failures = 0
    fun success() { failures = 0 }
    fun failed(): Boolean {
        failures = (failures + 1).coerceAtMost(limit)
        return failures >= limit
    }
}
// Overdue blocklists: first look shortly after connecting, then every few hours
private const val FIRST_UPDATE_CHECK_MS = 60_000L
private const val UPDATE_CHECK_MS = 3 * 60 * 60 * 1000L

// Closing TLS connections writes to the network, so sessions release their DoH client here
// rather than on the main thread, where the service stops them
private val closer = Executors.newSingleThreadExecutor { r -> Thread(r, "doh-close").apply { isDaemon = true } }

// Full IPv4 VPN: ordinary TCP/UDP is forwarded via protected sockets.
enum class LiveResolverSwitch { UNSUPPORTED, FAILED, COMMITTED }

class DohVpnService : VpnService() {

    companion object {
        @Volatile private var service: DohVpnService? = null
        // Without our VPN, HTTPS update traffic uses normal IPv4 routing.
        internal fun protectUpdate(socket: java.net.Socket): Boolean = service?.protect(socket) ?: true
        var onStarting: (String) -> Unit = {}
        var keepStrict: () -> Boolean = { false }
        var strictStillSelected: () -> Boolean = { false }
        private val _routeConflict = MutableStateFlow(false)
        val routeConflict: StateFlow<Boolean> = _routeConflict
        var onReady: (String) -> Boolean = { false }
        var requestId: () -> String? = { null }
        // Android "Always-on VPN" start without an app request: the app module
        // records a request from the saved configuration (no second service
        // start) and returns true when the tunnel may open.
        var alwaysOnStart: () -> Boolean = { false }
        // Android "Always-on VPN" with "Block connections without VPN" was
        // reported by the last established tunnel of this process. Then any
        // non-VPN DNS path is blocked by Android, so leaving the tunnel would
        // cut the device off instead of falling back to native DNS.
        @Volatile var lockdown = false
            private set
        var beforeReconnect: (String?) -> Boolean = { false }
        var onStopping: (String?) -> Boolean = { false }
        var onReleased: (String?) -> Unit = {}
        val startingOrActive get() = service != null
        const val ACTION_START = "cc.skysparkle.sparkledns.START"
        const val ACTION_STOP = "cc.skysparkle.sparkledns.STOP"
        // Who asked to disconnect, shown in the diagnosis report (bounded label).
        const val EXTRA_STOP_REASON = "cc.skysparkle.sparkledns.STOP_REASON"

        // Provider the tunnel is actually using, null when disconnected
        private val _active = MutableStateFlow<DohProvider?>(null)
        val active: StateFlow<DohProvider?> = _active
        private val _status = MutableStateFlow("VPN inaktiv")
        val status: StateFlow<String> = _status

        // Only while the existing VPN route is confirmed. Use its protected,
        // encrypted resolver; never issue a raw or fallback DNS request.
        internal suspend fun diagnosisProbe(): Pair<String, String>? {
            val capture = withContext(Dispatchers.Main.immediate) {
                val owner = service ?: return@withContext null
                val reader = owner.session ?: return@withContext null
                val provider = active.value ?: return@withContext null
                Triple(owner, reader, provider)
            } ?: return null
            val result = withContext(Dispatchers.IO) { capture.second.diagnosisProbe(capture.third) }
            return withContext(Dispatchers.Main.immediate) {
                if (service !== capture.first || capture.first.session !== capture.second || active.value != capture.third) null
                else capture.third.protocolName to result
            }
        }

        fun checkSystemRoute(): Boolean {
            val vpn = service ?: return false
            val reader = vpn.session ?: return false
            val cm = vpn.getSystemService(android.net.ConnectivityManager::class.java) ?: return false
            val route = localDnsRoute(cm) ?: return false
            return reader.checkResolver(route.network) && route == localDnsRoute(cm) && reader === vpn.session
        }

        /** Explicit confirmation in QuickTile. Keep the existing interface and DNS reader. */
        fun switchToCompatibility(id: String, confirm: () -> Boolean): Boolean {
            val vpn = service ?: return false
            val next = vpn.session ?: return false
            val provider = vpn.routeProvider ?: return false
            if (Looper.myLooper() != Looper.getMainLooper() ||
                vpn.sessionId != id || requestId() != id || !keepStrict() ||
                !routeConflict.value || !strictStillSelected() || !confirm()) return false
            vpn.clearMonitor()
            _routeConflict.value = false
            onStarting(id)
            vpn.updateStatus("Kompatibilitätsmodus wird verbunden …")
            vpn.beginRoute(next, provider, false)
            return true
        }

        /**
         * Prepare only the encrypted upstream on a protected socket, then
         * publish it on the very same TUN. If preparation or selection fails,
         * the already working resolver and network remain untouched.
         */
        suspend fun switchLiveResolver(
            id: String, candidate: DohProvider, commitSelection: () -> Boolean
        ): LiveResolverSwitch {
            if (!candidate.isDot) return LiveResolverSwitch.UNSUPPORTED
            val prepared = withContext(Dispatchers.Main.immediate) {
                val vpn = service ?: return@withContext null
                val reader = vpn.session ?: return@withContext null
                val old = active.value ?: return@withContext null
                val cm = vpn.getSystemService(android.net.ConnectivityManager::class.java)
                val route = localDnsRoute(cm) ?: return@withContext null
                if (keepStrict() || vpn.sessionId != id || requestId() != id ||
                    vpn.stopHandover != null || !reader.uses(old)) return@withContext null
                LivePreparation(vpn, reader, old, route)
            } ?: return LiveResolverSwitch.UNSUPPORTED

            val client = DohClient(prepared.vpn, candidate, dohFallbackFor(prepared.vpn, candidate)) { socket ->
                service === prepared.vpn && prepared.vpn.session === prepared.reader &&
                    requestId() == id && prepared.vpn.protect(socket)
            }
            var installed = false
            try {
                val usable = withContext(Dispatchers.IO) {
                    runCatching {
                        val reply = client.query(DnsMessage.buildQuery("example.org"))
                        DnsMessage.rcode(reply) == 0 &&
                            ((reply[6].toInt() and 255) != 0 || (reply[7].toInt() and 255) != 0)
                    }.getOrDefault(false)
                }
                if (!usable) return LiveResolverSwitch.FAILED
                return withContext(Dispatchers.Main.immediate) {
                    val vpn = prepared.vpn
                    val cm = vpn.getSystemService(android.net.ConnectivityManager::class.java)
                    if (service !== vpn || vpn.session !== prepared.reader || vpn.sessionId != id ||
                        requestId() != id || active.value != prepared.old || !prepared.reader.uses(prepared.old) ||
                        keepStrict() || vpn.stopHandover != null || localDnsRoute(cm) != prepared.route)
                        return@withContext LiveResolverSwitch.FAILED
                    // Construct the new cache/executor before committing settings.
                    val next = prepared.reader.prepareResolver(candidate, client)
                    if (!runCatching(commitSelection).getOrDefault(false)) {
                        next.retire()
                        return@withContext LiveResolverSwitch.FAILED
                    }
                    vpn.clearMonitor()
                    _active.value = null
                    prepared.reader.installResolver(next)
                    installed = true
                    DnsDiagnosis.route("resolver-swapped-in-place", candidate.protocolName)
                    Log.i("QtRoute", "stage=resolver-swapped-in-place transport=${if (candidate.isDot) "DOT" else "DOH"}")
                    vpn.updateStatus("DNS wird geprüft …")
                    // Re-prove the local resolver path, without establishing a new
                    // interface or changing Private DNS mode.
                    vpn.beginRoute(prepared.reader, candidate, false, reused = true)
                    LiveResolverSwitch.COMMITTED
                }
            } finally {
                if (!installed) closer.execute { runCatching { client.shutdown() } }
            }
        }

        private data class LivePreparation(
            val vpn: DohVpnService, val reader: Session, val old: DohProvider, val route: LocalDnsRoute
        )

        fun cacheUsage(): CacheUsage? = service?.session?.cache?.usage()

        fun checkConnection(): Boolean = service?.session?.probe() == true

    }

    private var readerFailures = 0
    private var readerRetry: Runnable? = null
    private var recovery: RouteRecovery? = null
    private var routeDeadline: Runnable? = null
    private var routeProvider: DohProvider? = null
    private val dnsBackoff = DnsRecoveryBackoff()
    private var dnsRecoveryTask: Runnable? = null
    private var dnsRecoveryInFlight: Any? = null
    private var sessionId: String? = null
    @Volatile private var session: Session? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private var stopHandover: Runnable? = null
    private var handoverId: String? = null
    private var handoverStarted = 0L

    // While protection is on the process lives for days: overdue blocklists are caught here even
    // when the system keeps holding back the update job
    private val updateCheck = object : Runnable {
        override fun run() {
            val app = applicationContext
            Thread({ runCatching { AutoUpdate.runIfDue(app) } }, "blocklist-due").start()
            mainHandler.postDelayed(this, UPDATE_CHECK_MS)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            beginExplicitStop(startId, stopReasonLabel(intent.getStringExtra(EXTRA_STOP_REASON)))
            return START_NOT_STICKY
        }
        // A cancelled or stale Android restart must never open an unsolicited tunnel.
        // Only the system's Always-on VPN start may create a request here, from
        // the saved configuration; in lockdown nothing passes until it is up.
        var requestedId = requestId()
        if (requestedId == null && intent?.action == VpnService.SERVICE_INTERFACE) {
            val claimed = runCatching { alwaysOnStart() }.getOrDefault(false)
            DnsDiagnosis.route(if (claimed) "always-on-start" else "always-on-refused")
            if (claimed) requestedId = requestId()
        }
        if (requestedId == null) {
            stopSession()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        // Android may redeliver START while the same request is loading filters,
        // validating its route or recovering a reader. Do not replace a live TUN
        // (and briefly lose DNS) merely because the same command was delivered twice.
        if (service === this && sessionId == requestedId && stopHandover == null) {
            return START_STICKY
        }
        sessionId = requestedId
        readerFailures = 0
        try {
            sessionId?.let(onStarting)
            startSession()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start VPN", e)
            stopSession()
            stopSelf()
            return START_NOT_STICKY
        }
        return if (service === this) START_STICKY else START_NOT_STICKY
    }

    override fun onRevoke() {
        // Another VPN, Always-on VPN or the system took the VPN slot.
        DnsDiagnosis.route("revoked")
        mainHandler.post { stopSession(); stopSelf() }
    }

    override fun onDestroy() {
        stopSession()
        super.onDestroy()
    }

    private var routeRevision = 0L
    private var strictMonitor: android.net.ConnectivityManager.NetworkCallback? = null

    private var nativeMonitor: android.database.ContentObserver? = null
    private var physicalMonitor: android.net.ConnectivityManager.NetworkCallback? = null

    private fun clearMonitor() {
        routeRevision++
        cancelDnsRecovery()
        dnsRecoveryInFlight = null
        readerRetry?.let { mainHandler.removeCallbacks(it) }
        readerRetry = null
        routeDeadline?.let { mainHandler.removeCallbacks(it) }
        routeDeadline = null
        recovery?.stop()
        recovery = null
        routeProvider = null
        nativeMonitor?.let {
            try {
                contentResolver.unregisterContentObserver(it)
            } catch (_: IllegalArgumentException) { /* Already removed. */ }
        }
        nativeMonitor = null
        strictMonitor?.let {
            try {
                getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(it)
            } catch (_: IllegalArgumentException) { /* Already removed. */ }
        }
        strictMonitor = null
        physicalMonitor?.let { runCatching { getSystemService(android.net.ConnectivityManager::class.java)?.unregisterNetworkCallback(it) } }
        physicalMonitor = null
    }

    private fun cancelDnsRecovery() {
        dnsRecoveryTask?.let { mainHandler.removeCallbacks(it) }
        dnsRecoveryTask = null
        dnsBackoff.reset()
    }

    /** Recover upstream-only failures without replacing the TUN or changing the
     * selected encryption/protocol. One outstanding probe and bounded backoff.
     * Do not turn queue saturation or unavailable filters into extra network load. */
    private fun scheduleDnsRecovery(source: Session) {
        if (dnsRecoveryTask != null || dnsRecoveryInFlight != null ||
            session !== source || active.value == null || !source.needsUpstreamRecovery()) return
        val task = Runnable {
            dnsRecoveryTask = null
            if (session !== source || active.value == null || !source.needsUpstreamRecovery()) return@Runnable
            val token = Any()
            dnsRecoveryInFlight = token
            Thread({
                var result = RecoveryProbeResult.SKIPPED
                try { result = source.recoverUpstream() } finally {
                    mainHandler.post {
                        if (dnsRecoveryInFlight === token) {
                            dnsRecoveryInFlight = null
                            if (session === source && active.value != null && source.needsUpstreamRecovery()) {
                                dnsBackoff.completed(result, source.fallbackCarrying())
                                scheduleDnsRecovery(source)
                            }
                        }
                    }
                }
            }, "sparkle-dns-recovery").start()
        }
        dnsRecoveryTask = task
        mainHandler.postDelayed(task, dnsBackoff.delay())
    }

    private fun rejectRoute(strict: Boolean) {
        stopSession()
        _routeConflict.value = strict
        _status.value = if (strict) "DNS-Route prüfen · lokale Filter inaktiv"
            else "Android-DNS nicht erreichbar · privates DNS prüfen"
        showAlert(R.string.sparkle_alert_stopped_title, R.string.sparkle_alert_stopped_text)
        stopSelf()
    }

    // Private DNS validation may finish after the initial resolver test. If Android
    // switches to its own resolver on the VPN, do not keep advertising local protection.
    private fun verifyRoute(next: Session, manager: android.net.ConnectivityManager, expected: String?): LocalDnsRoute? =
        runCatching {
            var proved: LocalDnsRoute? = null
            val ok = verifyResolverRoute(
                current = { session === next && requestId() == expected },
                localNetwork = { localDnsRoute(manager) },
                observed = { route ->
                    next.checkResolver(route.network).also { answer -> if (answer) proved = route }
                },
                settle = { SystemClock.sleep(350) },
            )
            if (ok) proved else null
        }.getOrNull()

    private fun beginRoute(next: Session, provider: DohProvider, strict: Boolean, reused: Boolean = false) {
        routeProvider = provider
        val expected = sessionId ?: return
        val revision = routeRevision
        val cm = getSystemService(android.net.ConnectivityManager::class.java)
        fun current() = session === next && sessionId == expected &&
            requestId() == expected && routeRevision == revision
        fun hasLocalRoute() = localDnsRoute(cm) != null
        fun routeLog(stage: String) {
            DnsDiagnosis.route(stage, provider.protocolName)
            Log.i("QtRoute", "stage=$stage transport=${if (provider.isDot) "DOT" else "DOH"}")
        }
        routeLog("start")

        // A nonfunctional DNS tunnel must not leave the system resolver stranded.
        // Leave enough time for Android validation and for the explicit compatibility choice.
        fun armRouteDeadline() {
            if (routeDeadline != null) return
            val timeout = Runnable {
                routeDeadline = null
                if (current() && _active.value == null) {
                    routeLog("deadline")
                    rejectRoute(strict)
                }
            }
            routeDeadline = timeout
            mainHandler.postDelayed(timeout, ROUTE_CONFIRMATION_TIMEOUT_MS)
        }
        fun disarmRouteDeadline() {
            routeDeadline?.let { mainHandler.removeCallbacks(it) }
            routeDeadline = null
        }
        armRouteDeadline()
        var prepared = reused
        var waitingForLease = 0
        fun challenge(done: (Boolean) -> Unit) {
            Thread({
                // UDP connect selects the source address without transmitting a packet.
                val routed = hasLocalRoute() && runCatching {
                    DatagramSocket().use { socket ->
                        socket.connect(InetAddress.getByAddress(byteArrayOf(10, 111, 222.toByte(), 2)), 53)
                        socket.localAddress.hostAddress == TUN_ADDRESS
                    }
                }.getOrDefault(false)
                mainHandler.post {
                    if (!current()) return@post
                    if (!routed || !hasLocalRoute()) {
                        routeLog(if (hasLocalRoute()) "source-mismatch" else "no-local-route")
                        done(false)
                        return@post
                    }
                    val first = !prepared
                    if (first) {
                        if (!runCatching { onReady(provider.url) }.getOrDefault(false)) {
                            routeLog("lease-wait")
                            // Never disable native DNS without the recovery service.
                            if (!strict && ++waitingForLease >= 2 && strictStillSelected()) {
                                waitingForLease = 0
                                onStarting(expected)
                            }
                            done(false)
                            return@post
                        }
                        prepared = true
                        updateStatus("Android-DNS wird geprüft …")
                    }
                    Thread({
                        if (first) SystemClock.sleep(900)
                        val proved = cm?.let { verifyRoute(next, it, expected) }
                        mainHandler.post {
                            if (current()) {
                                val ok = proved != null && proved == localDnsRoute(cm)
                                routeLog(if (ok) "probe-observed" else if (proved == null) "probe-missed" else "probe-stale")
                                done(ok)
                            }
                        }
                    }, "sparkle-system-dns").start()
                }
            }, "sparkle-route").start()
        }

        val watch = RouteRecovery(
            current = ::current,
            schedule = { task, delay -> mainHandler.postDelayed(task, delay) },
            remove = { mainHandler.removeCallbacks(it) },
            check = ::challenge,
        ) { ok ->
            if (!ok) {
                _active.value = null
                cancelDnsRecovery()
                _routeConflict.value = strict
                armRouteDeadline()
                updateStatus(if (strict) "VPN aktiv · Filterweg unbestätigt · Kompatibilitätsmodus prüfen"
                    else "VPN aktiv · DNS wird erneut geprüft")
            } else {
                val recovered = _active.value == null
                disarmRouteDeadline()
                _routeConflict.value = false
                _active.value = provider
                if (recovered) {
                    routeLog("confirmed")
                    updateStatus("DNS-Tunnel aktiv · ${provider.protocolName} wird geprüft")
                    Thread({ next.probe(forceReport = true) }, "sparkle-check").start()
                }
            }
        }
        recovery = watch
        // Do not advance the initial settle period on Android's immediate callback.
        val settle = if (reused) 0L else PRIVATE_DNS_SETTLE_MS
        val settleUntil = SystemClock.elapsedRealtime() + settle
        var lastDefault = cm?.activeNetwork
        var lastRoute = localDnsRoute(cm)
        fun validated(network: android.net.Network?) = network?.let {
            cm?.getNetworkCapabilities(it)?.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        } == true
        var lastValidated = validated(lastDefault)
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            private fun changed() {
                if (!current()) return
                val default = cm?.activeNetwork
                val route = localDnsRoute(cm)
                val isValidated = validated(default)
                if (default == lastDefault && route == lastRoute && isValidated == lastValidated) return
                lastDefault = default
                lastRoute = route
                lastValidated = isValidated
                routeLog("link-changed")
                watch.request(maxOf(400L, settleUntil - SystemClock.elapsedRealtime()))
            }
            override fun onAvailable(network: android.net.Network) = changed()
            override fun onCapabilitiesChanged(network: android.net.Network, caps: android.net.NetworkCapabilities) = changed()
            override fun onLinkPropertiesChanged(network: android.net.Network, links: android.net.LinkProperties) = changed()
            override fun onLost(network: android.net.Network) = changed()
        }
        try {
            cm?.registerDefaultNetworkCallback(callback, mainHandler)
            strictMonitor = callback
            val physical = object : android.net.ConnectivityManager.NetworkCallback() {
                private val addresses = HashMap<android.net.Network, Set<java.net.InetAddress>>()
                private fun ipv4(links: android.net.LinkProperties?): Set<java.net.InetAddress> =
                    links?.linkAddresses.orEmpty().map { it.address }
                        .filterIsInstance<java.net.Inet4Address>().toSet()

                override fun onLinkPropertiesChanged(network: android.net.Network, links: android.net.LinkProperties) {
                    if (current()) addresses[network] = ipv4(links)
                }

                override fun onLost(network: android.net.Network) {
                    if (!current()) return
                    val lost = addresses.remove(network).orEmpty()
                    // A callback for a secondary bearer is NOT a global
                    // disconnect. Inspect surviving physical networks, even if
                    // Android has not delivered their registration callbacks.
                    val surviving = runCatching {
                        cm?.allNetworks.orEmpty().filter { candidate ->
                            candidate != network && cm?.getNetworkCapabilities(candidate)?.let { caps ->
                                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                                    caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                                    !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)
                            } == true
                        }.associateWith { candidate ->
                            cm?.getLinkProperties(candidate)?.let { ipv4(it) }
                                ?: addresses[candidate].orEmpty()
                        }
                    }.getOrNull()
                    // If the snapshot itself failed, do not assert all paths
                    // are lost. Socket-level I/O and deadlines still apply.
                    val hasSurvivor = surviving?.isNotEmpty() ?: true
                    val loss = PhysicalPathLoss.from(lost,
                        surviving?.values?.flatten()?.toSet().orEmpty(), hasSurvivor)
                    routeLog(when {
                        loss.all -> "physical-network-lost-all"
                        loss.hasAffectedPaths -> "physical-network-lost-selective"
                        else -> "physical-network-lost-no-proven-source"
                    })
                    if (loss.hasAffectedPaths) next.resetForwarding(loss)
                }
            }
            cm?.registerNetworkCallback(android.net.NetworkRequest.Builder()
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), physical, mainHandler)
            physicalMonitor = physical
            if (strict) {
                val observer = object : android.database.ContentObserver(mainHandler) {
                    override fun onChange(selfChange: Boolean) {
                        // An explicit change outside QuickTile supersedes this session.
                        if (current() && !strictStillSelected()) rejectRoute(true)
                    }
                }
                nativeMonitor = observer
                for (key in listOf("private_dns_mode", "private_dns_specifier")) {
                    contentResolver.registerContentObserver(android.provider.Settings.Global.getUriFor(key), false, observer)
                }
            }
        } catch (_: RuntimeException) {
            Log.w(TAG, "Cannot watch the DNS route")
            rejectRoute(strict)
            return
        }
        watch.request(settle)
    }

    private fun startSession() {
        clearMonitor()
        _routeConflict.value = false
        val strict = keepStrict()
        if (strict && !strictStillSelected()) {
            rejectRoute(true)
            return
        }
        // The resolver challenge must not race a cold 1M+ entry index. Keep
        // native DNS intact until the reader can answer real queries as well.
        if (!Blocklist.ready.value || Blocklist.damaged.value) {
            val expected = sessionId
            val revision = routeRevision
            service = this
            updateStatus("Filterlisten werden geladen …")
            Thread({
                val ok = awaitFilterIndex(
                    { service === this && requestId() == expected },
                    { Blocklist.ready.value }, { Blocklist.damaged.value },
                    { SystemClock.sleep(100) },
                )
                mainHandler.post {
                    if (service !== this || revision != routeRevision ||
                        sessionId != expected || requestId() != expected) return@post
                    if (!ok) {
                        stopSession()
                        showAlert(R.string.sparkle_alert_stopped_title, R.string.sparkle_alert_stopped_text)
                        stopSelf()
                    } else {
                        try {
                            startSession()
                        } catch (e: Exception) {
                            Log.e(TAG, "Cannot start after filter load", e)
                            stopSession()
                            stopSelf()
                        }
                    }
                }
            }, "sparkle-await-index").start()
            return
        }
        val prefs = Prefs(this)
        val provider = prefs.resolve()

        // The app checks the address before connecting, but always-on VPN and a restart by the
        // system start the service directly. A tunnel with a broken URL would fail every lookup.
        if (!provider.isDot) {
            Log.e(TAG, "Only DNS-over-TLS is supported, not starting")
            stopSession()
            showAlert(
                R.string.sparkle_alert_bad_url_title,
                R.string.sparkle_alert_bad_url_text,
            )
            stopSelf()
            return
        }

        service = this
        updateStatus("DNS wird verbunden …")
        val builder = Builder()
            .setSession(provider.displayName(this))
            .addAddress(TUN_ADDRESS, 32)
            .addRoute(DNS_ADDRESS, 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(DNS_ADDRESS)
            .setMtu(MTU)
            .setBlocking(true)
            // IPv6 is intentionally not enabled. Protected IPv4 sockets exit
            // over the physical network; all unprotected IPv4 enters the TUN.
            .allowFamily(OsConstants.AF_INET)
        // Metered follows the underlying physical network (Android 10+ default).
        // Forcing unmetered made mobile data look like Wi-Fi, so "Wi-Fi only"
        // downloads and backups could use the mobile data plan.

        // The new interface replaces the old one in place, so DNS never leaks during a server switch
        val tun = runCatching { builder.establish() }.onFailure { Log.e(TAG, "Cannot establish the VPN", it) }.getOrNull()
        if (tun != null) {
            val locked = runCatching { isAlwaysOn && isLockdownEnabled }.getOrDefault(false)
            if (locked != lockdown) DnsDiagnosis.route(if (locked) "lockdown-on" else "lockdown-off")
            lockdown = locked
        }
        val previous = session
        if (tun == null) {
            if (previous != null) { onSessionFailed(previous); return }
            stopSession()
            stopSelf()
            return
        }

        val next = try {
            Session(tun, provider, DohClient(this, provider, dohFallbackFor(this, provider)) { socket -> protect(socket) },
                { socket -> protect(socket) }, { socket -> protect(socket) }, ::onSessionFailed) { source, generation, ok, reason ->
                mainHandler.post {
                    if (source === session && active.value == generation.provider && source.healthIsCurrent(generation, ok, reason)) {
                        DnsDiagnosis.health(generation.provider.protocolName, if (ok) null else reason?.name ?: "UNKNOWN")
                        updateStatus(if (ok) "${generation.provider.name} · ${generation.provider.protocolName} verbunden"
                            else "${reason?.description ?: "DNS nicht erreichbar"} · kein DNS-Ersatz")
                        if (source.needsUpstreamRecovery()) scheduleDnsRecovery(source) else cancelDnsRecovery()
                    }
                }
            }
        } catch (e: IOException) {
            // A tunnel nobody reads would swallow every DNS lookup on the device
            runCatching { tun.close() }
            throw e
        }
        session = next.also { it.start() }
        DnsDiagnosis.route("tun-established", provider.protocolName)
        runCatching { previous?.stop() }

        _active.value = null
        beginRoute(next, provider, strict)
        mainHandler.removeCallbacks(updateCheck)
        mainHandler.postDelayed(updateCheck, FIRST_UPDATE_CHECK_MS)
        getSystemService(NotificationManager::class.java)?.cancel(ALERT_NOTIFICATION_ID)


    }

    private fun restoreNativeDns(): Boolean {
        val stoppingId = sessionId ?: return false
        sessionId = null
        return try {
            onStopping(stoppingId)
        } catch (e: Exception) {
            Log.e(TAG, "Native DNS restoration callback failed; releasing VPN anyway", e)
            false
        }
    }

    private fun beginExplicitStop(startId: Int, reason: String) {
        DnsDiagnosis.route("stop-requested", reason)
        // Only a live compatibility-mode VPN has borrowed the native strict mode.
        // An external Off/Automatic choice, revoke, failure or a second stop must
        // not wait for DNS. Pending stop ownership remains armed until actual close.
        val borrowed = runCatching {
            session != null && sessionId != null && !keepStrict() &&
                android.provider.Settings.Global.getString(contentResolver, "private_dns_mode") == "off"
        }.getOrDefault(false)
        if (!borrowed || stopHandover != null) {
            stopSession()
            stopSelf(startId)
            return
        }
        clearMonitor()
        mainHandler.removeCallbacks(updateCheck)
        handoverId = sessionId
        handoverStarted = SystemClock.elapsedRealtime()
        val nativeStrict = restoreNativeDns()
        Log.i("QtHandover", "nativeSettingStrict=$nativeStrict elapsedMs=${SystemClock.elapsedRealtime() - handoverStarted}")
        if (!nativeStrict) {
            stopSession()
            stopSelf(startId)
            return
        }
        // Give Android a bounded interval to process the strict-mode Settings event
        // on its physical networks. The TUN reader and its normal encrypted upstream
        // remain alive. Never reopen port 853/53, change the resolver, or wait for
        // validation indefinitely; this is not a kill switch.
        runCatching { updateStatus("Privater DNS wird wiederhergestellt …") }
        val finish = Runnable {
            stopSession()
            stopSelf(startId)
        }
        stopHandover = finish
        if (!mainHandler.postDelayed(finish, NATIVE_HANDOVER_MS)) finish.run()
    }

    private fun stopSession() {
        // A late onDestroy/onRevoke from the old Service instance must not
        // clear the replacement instance's global state or notification.
        if (service != null && service !== this) {
            stopHandover?.let { mainHandler.removeCallbacks(it) }
            stopHandover = null
            clearMonitor()
            mainHandler.removeCallbacks(updateCheck)
            runCatching { session?.stop() }
            session = null
            sessionId = null
            handoverId = null
            return
        }
        stopHandover?.let { mainHandler.removeCallbacks(it) }
        stopHandover = null
        clearMonitor()
        mainHandler.removeCallbacks(updateCheck)
        val prepared = handoverId
        val closingId = prepared ?: sessionId
        val handoverStart = if (prepared != null) handoverStarted else SystemClock.elapsedRealtime()
        handoverId = null
        handoverStarted = 0L
        if (prepared == null) {
            val nativeStrict = restoreNativeDns()
            if (closingId != null) Log.i("QtHandover", "nativeSettingStrict=$nativeStrict elapsedMs=${SystemClock.elapsedRealtime() - handoverStart}")
        }
        runCatching { session?.stop() }
        if (closingId != null) {
            DnsDiagnosis.route("tun-closed", duration = SystemClock.elapsedRealtime() - handoverStart)
            Log.i("QtHandover", "tunCloseReturned elapsedMs=${SystemClock.elapsedRealtime() - handoverStart}")
        }
        session = null
        _active.value = null
        service = null
        runCatching { onReleased(closingId) }
        _routeConflict.value = false
        _status.value = "VPN inaktiv"
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
    }

    // On reader failure, restore native DNS and release the dead interface before retrying.
    // The backoff never intentionally blocks normal Internet access. There is no kill switch.
    private fun onSessionFailed(failed: Session) {
        mainHandler.post {
            if (session !== failed) return@post
            clearMonitor()
            _active.value = null
            _routeConflict.value = false
            val id = sessionId
            DnsDiagnosis.route("reader-failed")
            Log.i("QtRoute", "stage=reader-failed")
            // A dead reader's TUN must be released before resuming the selected
            // native resolver or opening another Android interface.
            session = null
            runCatching { failed.stop() }
            val canRetry = id != null && id == requestId() &&
                runCatching { beforeReconnect(id) }.getOrDefault(false)
            if (!canRetry) {
                stopSession()
                showAlert(R.string.sparkle_alert_stopped_title, R.string.sparkle_alert_stopped_text)
                stopSelf()
                return@post
            }
            updateStatus("VPN unterbrochen · nativer DNS aktiv · erneuter Verbindungsversuch")
            val manager = getSystemService(android.net.ConnectivityManager::class.java)
            val gate = VpnRouteReleaseGate<android.net.Network>()
            val delay = if (readerFailures == 0) 0L else retryDelay(readerFailures - 1)
            val releaseDeadline = SystemClock.elapsedRealtime() + delay + 30_000L
            val retry = object : Runnable {
                override fun run() {
                    if (service !== this@DohVpnService || session != null || id != sessionId) return
                    val expired = SystemClock.elapsedRealtime() >= releaseDeadline
                    if (id != requestId() || expired) {
                        Log.i("QtRoute", "stage=${if (expired) "reader-release-timeout" else "reader-release-cancelled"}")
                        stopSession()
                        stopSelf()
                        return
                    }
                    val physical = manager?.let(VpnRouteRelease::physicalDefault)
                    if (!gate.observe(physical, SystemClock.elapsedRealtime())) {
                        mainHandler.postDelayed(this, 100L)
                        return
                    }
                    Log.i("QtRoute", "stage=reader-release-ready")
                    if (!runCatching { beforeReconnect(id) }.getOrDefault(false)) {
                        stopSession()
                        stopSelf()
                        return
                    }
                    try {
                        readerRetry = null
                        startSession()
                    } catch (e: Exception) {
                        Log.w(TAG, "Cannot re-establish DNS tunnel", e)
                        stopSession()
                        stopSelf()
                    }
                }
            }
            readerRetry = retry
            mainHandler.postDelayed(retry, delay)
            readerFailures = (readerFailures + 1).coerceAtMost(6)
        }
    }

    private fun showAlert(titleRes: Int, textRes: Int) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(ALERT_CHANNEL_ID, getString(R.string.sparkle_alert_channel), NotificationManager.IMPORTANCE_DEFAULT)
        )
        val openApp = PendingIntent.getActivity(
            this, 2,
            requireNotNull(packageManager.getLaunchIntentForPackage(packageName)).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val text = getString(textRes)
        val notification = Notification.Builder(this, ALERT_CHANNEL_ID)
            .setSmallIcon(R.drawable.sparkle_ic_notification)
            .setContentTitle(getString(titleRes))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp)
            .setAutoCancel(true)
            .build()
        runCatching { manager.notify(ALERT_NOTIFICATION_ID, notification) }
    }

    private fun updateStatus(label: String) {
        if (_status.value == label && active.value != null) return
        _status.value = label
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.sparkle_notif_channel), NotificationManager.IMPORTANCE_LOW)
        )

        val openApp = PendingIntent.getActivity(
            this, 0,
            requireNotNull(packageManager.getLaunchIntentForPackage(packageName)).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this, 1,
            Intent(this, DohVpnService::class.java).setAction(ACTION_STOP).putExtra(EXTRA_STOP_REASON, "NOTIFICATION"),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.sparkle_ic_notification)
            // One line: the server is all there is to know, Disconnect is under the expand arrow
            .setContentTitle(label)
            .setOnlyAlertOnce(true)
            .setContentIntent(openApp)
            .setOngoing(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.sparkle_ic_notification),
                    getString(R.string.sparkle_disconnect),
                    stop,
                ).build()
            )
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }
}

private class Session(
    private val tun: ParcelFileDescriptor,
    provider: DohProvider,
    doh: DohClient,
    private val protectTcp: (java.net.Socket) -> Boolean,
    private val protectUdp: (DatagramSocket) -> Boolean,
    private val onFailure: (Session) -> Unit,
    private val report: (Session, Session.ResolverGeneration, Boolean, DnsFailure?) -> Unit,
) {
    private val alive = AtomicBoolean(true)
    private val output = FileOutputStream(tun.fileDescriptor)

    /** All resolver-specific state belongs to this generation. No response,
     * cached value, worker, TCP DNS flow or health notification from a retired
     * resolver may be published after the next generation is installed. */
    inner class ResolverGeneration(val provider: DohProvider, val client: DohClient) {
        val isDoh = !provider.isDot
        val pool = createDnsExecutor(isDoh)
        val localPool = createLocalDnsExecutor()
        val cache = DnsCache()
        val serverFailures = DnsServerFailureCache(SystemClock::elapsedRealtime)
        val serverFailureProbe = ServerFailureProbeLimiter()
        val staleRefreshPool = createStaleRefreshExecutor()
        val staleRefresh = StaleRefresher(staleRefreshPool)
        val dohFallback = DohFallbackState(SystemClock::elapsedRealtime)
        val testPacer = TestQueryPacer(SystemClock::elapsedRealtime)
        val warmGate = WarmUpGate(SystemClock::elapsedRealtime)
        val warmPool = createWarmUpExecutor()

        init {
            // One bootstrap lookup at session start; off the packet path.
            if (client.hasFallback) runCatching { staleRefreshPool.execute { client.prewarmFallback() } }
        }
        val pendingUdp = DnsInflight<PendingUdp>()
        val healthy = OrderedResolverHealth<DnsHealth>()
        val probeGate = ResolverProbeGate()
        val failureTimes = java.util.concurrent.ConcurrentHashMap<DnsFailure, Long>()
        val dnsTcp = Ipv4TcpForwarder(protectTcp, { emit(it, this) }, maxFlows = 16) { _, query ->
            resolveDns(this, query, SystemClock.elapsedRealtime())?.let { diagnosticClientReply(query, it) }
        }
        fun retire() {
            staleRefreshPool.shutdownNow()
            warmPool.shutdownNow()
            localPool.shutdownNow()
            pool.shutdownNow()
            pendingUdp.clear()
            serverFailures.clear()
            closer.execute {
                runCatching { dnsTcp.close() }
                runCatching { client.shutdown() }
            }
        }
    }

    @Volatile private var resolver = ResolverGeneration(provider, doh)
    val cache: DnsCache get() = resolver.cache
    fun uses(provider: DohProvider) = alive.get() && resolver.provider == provider
    private fun current(generation: ResolverGeneration) = alive.get() && resolver === generation
    fun prepareResolver(provider: DohProvider, client: DohClient) = ResolverGeneration(provider, client)
    fun installResolver(next: ResolverGeneration) {
        // Use the same lock as actual TUN emission: a retired generation can
        // never write its DNS response after the swap has been committed.
        val old = synchronized(output) {
            val previous = resolver
            resolver = next
            previous
        }
        old.retire()
    }

    // Independent of the selected DNS generation. A resolver switch must not
    // tear down an unrelated HTTPS stream.
    private val tcp = Ipv4TcpForwarder(protectTcp, { emit(it) }, maxFlows = 160,
        reportFailure = { code -> DnsDiagnosis.detail("DoT", "ipv4-tcp", code) }) { _, _ ->
        error("TCP/53 must use the resolver generation")
    }
    private val udp = Ipv4UdpForwarder(protectUdp, { emit(it) },
        reportFailure = { code -> DnsDiagnosis.detail("DoT", "ipv4-udp", code) })

    // Retire only sockets on the lost source path; local DNS TCP flows have
    // no physical socket and can still answer filters/cache during an outage.
    fun resetForwarding(loss: PhysicalPathLoss) {
        val generation = resolver
        if (loss.all) generation.serverFailures.clear()
        generation.client.onPhysicalNetworkLost(loss)
        tcp.networkLost(loss)
        udp.networkLost(loss)
    }

    // stop() closes the write end, which wakes the reader at once.
    private val wakeup = ParcelFileDescriptor.createPipe()
    private val reader = Thread(::readLoop, "tun-reader")
    private val failureNotified = AtomicBoolean(false)
    private val writeFailures = TunWriteFailures()

    fun healthIsCurrent(generation: ResolverGeneration, ok: Boolean, reason: DnsFailure?) =
        current(generation) && generation.healthy.get() == DnsHealth(ok, reason)

    fun fallbackCarrying(): Boolean = resolver.dohFallback.carrying()

    fun needsUpstreamRecovery(): Boolean = alive.get() && when (resolver.healthy.get()?.reason) {
        DnsFailure.UPSTREAM, DnsFailure.SERVER_FAILURE, DnsFailure.DEADLINE, DnsFailure.BOOTSTRAP_FAILURE -> true
        else -> false
    }

    fun recoverUpstream(): RecoveryProbeResult {
        val generation = resolver
        if (!current(generation) || !needsUpstreamRecovery() ||
            !Blocklist.ready.value || Blocklist.damaged.value) return RecoveryProbeResult.SKIPPED
        // DoH recovery gets one independent probe, even while data workers are backlogged.
        return generation.probeGate.tryRun {
            if (!current(generation) || !needsUpstreamRecovery()) return@tryRun RecoveryProbeResult.SKIPPED
            val ticket = generation.healthy.begin()
            val started = SystemClock.elapsedRealtime()
            val result = probeResult(generation, fresh = true)
            if (!current(generation)) return@tryRun RecoveryProbeResult.SKIPPED
            DnsDiagnosis.detail(generation.provider.protocolName, "recovery",
                if (result.ok) "OK" else result.reason?.name ?: "UNKNOWN",
                SystemClock.elapsedRealtime() - started)
            health(generation, ticket, result.ok, result.reason)
            Log.i(TAG, "DNS automatic recovery ok=${result.ok}")
            if (result.ok) RecoveryProbeResult.OK else RecoveryProbeResult.FAILED
        } ?: RecoveryProbeResult.SKIPPED
    }

    /** Finish one DoT and one emergency connection in the background with a
     * long budget, so the next requests find them ready on a slow link. Not
     * while the emergency path is already answering (resolver block). */
    private fun warmUpAfterFailure(generation: ResolverGeneration) {
        if (!current(generation) || generation.dohFallback.carrying() || !generation.warmGate.tryStart()) return
        val protocol = generation.provider.protocolName
        val pending = java.util.concurrent.atomic.AtomicInteger(if (generation.client.hasFallback) 2 else 1)
        fun finished() { if (pending.decrementAndGet() == 0) generation.warmGate.done() }
        fun launch(task: () -> Unit) {
            runCatching { generation.warmPool.execute { try { task() } finally { finished() } } }
                .onFailure { finished() }
        }
        launch {
            val started = SystemClock.elapsedRealtime()
            val ok = runCatching { generation.client.warmDot(DnsMessage.buildQuery("example.org"), WARM_UP_BUDGET_MS) }.isSuccess
            DnsDiagnosis.detail(protocol, "warm-up", if (ok) "DOT_OK" else "DOT_FAILED", SystemClock.elapsedRealtime() - started)
            if (ok && current(generation)) health(generation, generation.healthy.begin(), true)
        }
        if (generation.client.hasFallback) launch {
            val started = SystemClock.elapsedRealtime()
            val ok = runCatching { generation.client.warmFallback(DnsMessage.buildQuery("example.org"), WARM_UP_BUDGET_MS) }.isSuccess
            DnsDiagnosis.detail(protocol, "warm-up", if (ok) "DOH_OK" else "DOH_FAILED", SystemClock.elapsedRealtime() - started)
        }
    }

    private fun checkServerFailure(generation: ResolverGeneration) {
        if (!current(generation) || needsUpstreamRecovery() ||
            !generation.serverFailureProbe.acquire(SystemClock.elapsedRealtime())) return
        // Independent, rate-limited health probe. Ordinary successful queries
        // can still establish health while a single domain fails.
        Thread({
            generation.probeGate.tryRun {
                if (!current(generation)) return@tryRun RecoveryProbeResult.SKIPPED
                val ticket = generation.healthy.begin()
                val started = SystemClock.elapsedRealtime()
                val result = probeResult(generation)
                if (!current(generation)) return@tryRun RecoveryProbeResult.SKIPPED
                DnsDiagnosis.detail(generation.provider.protocolName, "server-failure-probe",
                    if (result.ok) "OK" else result.reason?.name ?: "UNKNOWN",
                    SystemClock.elapsedRealtime() - started)
                health(generation, ticket, result.ok, result.reason)
                if (result.ok) RecoveryProbeResult.OK else RecoveryProbeResult.FAILED
            }
        }, "sparkle-server-check").start()
    }

    private fun health(generation: ResolverGeneration, ticket: Long, ok: Boolean,
        reason: DnsFailure? = null, forceReport: Boolean = false) {
        val state = DnsHealth(ok, reason)
        if (!current(generation)) return
        val change = generation.healthy.publish(ticket, state)
        // A late result of an older parallel query must not reopen the
        // emergency path after a newer DoT answer already ended it.
        if (change == OrderedResolverHealth.Change.STALE) return
        // An authenticated DoT answer ends the DoH emergency path at once; a DoT
        // failure (query or probe) sends new lookups to DoH first.
        if (ok) generation.dohFallback.dotWorks() else if (generation.client.hasFallback) generation.dohFallback.dotFailed()
        if (!ok) warmUpAfterFailure(generation)
        // Short-lived SERVFAILs remembered during the outage must not answer
        // for the recovered resolver.
        if (ok && change == OrderedResolverHealth.Change.CHANGED) generation.serverFailures.clear()
        if (change == OrderedResolverHealth.Change.CHANGED || forceReport) report(this, generation, ok, reason)
        if (reason != null) {
            val now = SystemClock.elapsedRealtime()
            generation.failureTimes.compute(reason) { _, last ->
                if (last == null || now - last >= 10_000L) {
                    Log.w(TAG, "DNS failure=$reason workers=${generation.pool.activeCount} queued=${generation.pool.queue.size}")
                    now
                } else last
            }
        }
    }

    private val probes = java.util.concurrent.ConcurrentHashMap<String, AtomicBoolean>()

    // Unique for every run. A prior success or a cached negative answer cannot pass a new check.
    fun checkResolver(network: android.net.Network): Boolean {
        val generation = resolver
        val name = "qt-check-" + java.util.UUID.randomUUID() + ".example.org"
        val received = AtomicBoolean()
        val callbackResult = java.util.concurrent.atomic.AtomicReference("timeout")
        probes[name] = received
        try {
            // getAllByName can block for the full system resolver timeout on
            // unreachable DoT. Bound each attempt and cancel the outstanding query.
            val done = java.util.concurrent.CountDownLatch(1)
            val signal = android.os.CancellationSignal()
            try {
                android.net.DnsResolver.getInstance().query(
                    network, name, android.net.DnsResolver.TYPE_A,
                    android.net.DnsResolver.FLAG_NO_CACHE_STORE, // Every challenge has a new UUID.
                    java.util.concurrent.Executor { it.run() }, signal,
                    object : android.net.DnsResolver.Callback<List<InetAddress>> {
                        override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                            callbackResult.set("answer")
                            done.countDown()
                        }
                        override fun onError(error: android.net.DnsResolver.DnsException) {
                            callbackResult.set("error")
                            done.countDown()
                        }
                    },
                )
                done.await(1200, java.util.concurrent.TimeUnit.MILLISECONDS)
                return current(generation) && received.get()
            } finally { signal.cancel() }
        } catch (_: Exception) {
            callbackResult.set("exception")
            return false
        } finally {
            probes.remove(name)
            Log.i("QtRoute", "stage=resolver-challenge transport=${if (generation.isDoh) "DOH" else "DOT"} observed=${received.get()} callback=${callbackResult.get()}")
        }
    }

    private fun probeResult(generation: ResolverGeneration, fresh: Boolean = false): DnsHealth = try {
        val reply = generation.client.probe(DnsMessage.withDiagnosticEdns(DnsMessage.buildQuery("example.org")), fresh)
        if (DnsMessage.rcode(reply) == 0) DnsHealth(true, null)
        else DnsHealth(false, DnsFailure.SERVER_FAILURE)
    } catch (failure: Exception) {
        DnsHealth(false, failureReason(failure))
    }

    private fun failureReason(failure: Exception) = when (failure) {
        is javax.net.ssl.SSLException -> DnsFailure.TLS_FAILURE
        is java.net.UnknownHostException -> DnsFailure.BOOTSTRAP_FAILURE
        is DohResponseException -> DnsFailure.SERVER_FAILURE
        is java.io.InterruptedIOException -> DnsFailure.DEADLINE
        else -> DnsFailure.UPSTREAM
    }

    fun diagnosisProbe(provider: DohProvider): String {
        val generation = resolver
        if (!current(generation) || generation.provider != provider) return "SKIPPED"
        val result = generation.probeGate.tryRun { 
            probeResult(generation)
        } ?: return "SKIPPED"
        return if (!current(generation)) "SKIPPED" else if (result.ok) "OK" else result.reason?.name ?: "UNKNOWN"
    }

    fun probe(forceReport: Boolean = false): Boolean {
        if (!alive.get()) return false
        val generation = resolver
        return generation.probeGate.tryRun {
            if (!current(generation)) return@tryRun false
            val ticket = generation.healthy.begin()
            val result = probeResult(generation)
            health(generation, ticket, result.ok, result.reason, forceReport)
            current(generation) && result.ok
        } ?: false
    }

    fun start() = reader.start()

    fun stop() {
        if (!alive.getAndSet(false)) return
        val generation = resolver
        generation.retire()
        runCatching { wakeup[1].close() }
        runCatching { tcp.close() }
        runCatching { udp.close() }
        // The pipe wakes the reader at once; let it leave before its descriptor is closed and
        // possibly reused by something else
        if (Thread.currentThread() !== reader) runCatching { reader.join(READER_JOIN_MS) }
        runCatching { tun.close() }
        // The resolver generation already retires its own sockets and workers.
    }

    private fun readLoop() {
        val input = FileInputStream(tun.fileDescriptor)
        val buf = ByteArray(MTU)
        val tunFd = StructPollfd().apply {
            fd = tun.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        val wakeupFd = StructPollfd().apply {
            fd = wakeup[0].fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        val fds = arrayOf(tunFd, wakeupFd)

        var badPackets = 0

        try {
            while (alive.get()) {
                val n = try {
                    // Sleeps until a packet arrives or stop() closes the pipe
                    if (Os.poll(fds, -1) <= 0) continue
                    if (wakeupFd.revents.toInt() != 0) {
                        // Only stop() touches the pipe, so this ends the loop
                        readerFailed(null)
                        return
                    }
                    input.read(buf)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EINTR) continue
                    readerFailed(e)
                    return
                } catch (e: IOException) {
                    readerFailed(e)
                    return
                }
                if (n < 0) {
                    readerFailed(null)
                    return
                }
                try {
                    val datagram = Packet.parseUdp(buf, n)
                    if (datagram != null) {
                        if (datagram.dstPort == 53 && datagram.payload.isNotEmpty()) dispatch(datagram)
                        else if (datagram.dstIp == DNS_IPV4 || datagram.dstPort == 53 ||
                            DnsEgressPolicy.blockUdp(datagram.dstIp, datagram.dstPort)) {
                            // Fail prohibited QUIC/DoQ promptly; never let the
                            // local browser wait for a silently discarded handshake.
                            Packet.udpPortUnreachable(buf, n)?.let { emit(it) }
                        } else udp.forward(datagram)
                    } else Ipv4TcpPacket.parse(buf, n)?.let { segment ->
                        if (segment.dport == 53) resolver.dnsTcp.forward(segment)
                        else if (segment.dst == DNS_IPV4) tcp.abort(segment)
                        else tcp.forward(segment)
                    }
                    badPackets = 0
                } catch (e: RejectedExecutionException) {
                    readerFailed(e)
                    return
                } catch (e: RuntimeException) {
                    // One packet the code cannot handle must not stop DNS for the whole device
                    Log.w(TAG, "Dropped a packet", e)
                    if (++badPackets >= MAX_BAD_PACKETS) {
                        readerFailed(e)
                        return
                    }
                }
            }
        } finally {
            runCatching { wakeup[0].close() }
        }
    }

    // stop() closes the tunnel, which also ends the loop; only an unexpected end is a failure
    private fun readerFailed(cause: Throwable?) {
        if (!alive.get() || !failureNotified.compareAndSet(false, true)) return
        Log.e(TAG, "Tunnel I/O unavailable", cause)
        onFailure(this)
    }

    // UDP decisions take a bounded, local-only lane before joining the upstream
    // worker queue. TCP already has separate per-flow workers and uses the same
    // preflight. No cache hit or block needs to wait for an encrypted request.
    private fun dispatch(query: UdpPacket) {
        val question = DnsMessage.question(query.payload)
        if (question != null && !DnsMessage.isResponse(query.payload) && u16(query.payload, 4) == 1) {
            probes[question.name]?.let {
                it.set(true)
                DnsMessage.errorReply(query.payload, DnsMessage.RCODE_NXDOMAIN)?.let { reply -> write(query, reply) }
                return
            }
        }
        val generation = resolver
        val queued = SystemClock.elapsedRealtime()
        fun rejected(reason: String) {
            if (current(generation)) {
                localFailure(generation, query.payload, queued, reason)?.let { write(query, it, generation) }
            }
        }
        try {
            generation.localPool.execute {
                if (!current(generation)) return@execute
                val local = localReply(generation, query.payload, queued)
                if (local != null) {
                    local.answer?.let { write(query, it, generation) }
                } else {
                    if (remainingDohBudget(queued, SystemClock.elapsedRealtime()) == 0L) {
                        rejected("QUEUE_DEADLINE")
                    } else {
                        // Only the first identical ordinary DNS question occupies a
                        // worker/queue slot. Followers retain their own packet/ID.
                        val batch = generation.pendingUdp.join(ordinaryDnsWireKey(query.payload), PendingUdp(query, queued))
                            ?: return@execute
                        fun complete(answer: ByteArray?, origin: DnsReplyOrigin = DnsReplyOrigin.LOCAL) {
                            val followers = generation.pendingUdp.complete(batch)
                            if (!current(generation)) return
                            answer?.let { write(query, it, generation) }
                            for (follower in followers) {
                                if (!current(generation)) break
                                val message = follower.packet.payload
                                val localNow = localReply(generation, message, follower.queued)
                                if (localNow != null) {
                                    localNow.answer?.let { write(follower.packet, it, generation) }
                                } else if (answer != null && origin != DnsReplyOrigin.LOCAL &&
                                    remainingDohBudget(follower.queued, SystemClock.elapsedRealtime()) > 0) {
                                    val elapsed = SystemClock.elapsedRealtime() - follower.queued
                                    val rcode = DnsMessage.rcode(answer)
                                    val status = if (rcode == DnsMessage.RCODE_SERVFAIL) QueryStatus.FAILED else QueryStatus.OK
                                    DnsDiagnosis.detail(generation.provider.protocolName, "local-dns", "COALESCED", elapsed)
                                    QueryLog.record(DnsMessage.question(message), status,
                                        elapsed.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), -1, rcode,
                                        generation.provider.name, generation.provider.protocolName,
                                        failureSource = if (status == QueryStatus.FAILED) origin.followerFailureSource else null,
                                        authenticatedResponse = if (status == QueryStatus.FAILED &&
                                            origin == DnsReplyOrigin.AUTHENTICATED) answer else null)
                                    write(follower.packet, answer, generation)
                                } else {
                                    localFailure(generation, message, follower.queued,
                                        if (remainingDohBudget(follower.queued, SystemClock.elapsedRealtime()) == 0L)
                                            "COALESCED_DEADLINE" else "COALESCED_UNAVAILABLE")
                                        ?.let { write(follower.packet, it, generation) }
                                }
                            }
                        }
                        try {
                            generation.pool.execute {
                                var answer: ByteArray? = null
                                var origin = DnsReplyOrigin.LOCAL
                                try {
                                    // Recheck local policy after waiting, including
                                    // updated filters and the generation's cache.
                                    answer = resolveDns(generation, query.payload, queued) { origin = it }
                                } finally { complete(answer, origin) }
                            }
                        } catch (_: RejectedExecutionException) {
                            complete(localFailure(generation, query.payload, queued, "UPSTREAM_QUEUE_FULL"))
                        }
                    }
                }
            }
        } catch (_: RejectedExecutionException) { rejected("LOCAL_QUEUE_FULL") }
    }

    // Local failures are evidence about the local path, not upstream health.
    // In particular a full queue must not overwrite an ongoing DoH recovery.
    private fun localFailure(generation: ResolverGeneration, message: ByteArray,
        queued: Long, reason: String): ByteArray? {
        if (!current(generation)) return null
        val elapsed = (SystemClock.elapsedRealtime() - queued).coerceAtLeast(0)
        val protocol = generation.provider.protocolName
        DnsDiagnosis.detail(protocol, "local-dns", reason, elapsed)
        // Every path below has already passed the local filter for this query.
        if (reason !in NO_STALE_REASONS) staleAnswer(generation, message, queued, reason)?.let { return it }
        QueryLog.record(DnsMessage.question(message), QueryStatus.FAILED, elapsed.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), -1,
            resolver = generation.provider.name, protocol = protocol, failureSource = "LOCAL")
        return DnsMessage.servfail(message)
    }

    private fun refreshStale(generation: ResolverGeneration, message: ByteArray) {
        val question = DnsMessage.question(message) ?: return
        val query = message.copyOf()
        val protocol = generation.provider.protocolName
        generation.staleRefresh.schedule("${question.name.lowercase(java.util.Locale.ROOT)}/${question.type}") {
            if (!current(generation)) return@schedule
            val fresh = runCatching { generation.client.query(query, DOH_REQUEST_BUDGET_MS) }.getOrNull()
                ?.takeIf { DnsMessage.rcode(it) != DnsMessage.RCODE_SERVFAIL }
            if (fresh != null && current(generation)) {
                generation.cache.put(query, fresh)
                generation.serverFailures.remove(query)
            }
            DnsDiagnosis.detail(protocol, "stale-refresh", if (fresh != null) "OK" else "FAILED")
        }
    }

    /** Same resolver over DoH after a DoT failure; null when off, failed or outdated. */
    private fun viaDohFallback(generation: ResolverGeneration, message: ByteArray, queued: Long,
        budgetMs: Long, replyOrigin: (DnsReplyOrigin) -> Unit): ByteArray? {
        if (!generation.client.hasFallback || budgetMs < DOH_FALLBACK_MIN_MS || !current(generation)) return null
        val protocol = generation.provider.protocolName
        val started = SystemClock.elapsedRealtime()
        val answer = try {
            generation.client.queryFallback(message, budgetMs)
        } catch (failure: Exception) {
            DnsDiagnosis.detail(protocol, "doh-fallback", "FAILED:" + dohFailureLabel(failure),
                SystemClock.elapsedRealtime() - started)
            return null
        }
        if (!current(generation)) return null
        if (DnsMessage.rcode(answer) == DnsMessage.RCODE_SERVFAIL) {
            DnsDiagnosis.detail(protocol, "doh-fallback", "SERVFAIL", SystemClock.elapsedRealtime() - started)
            return null
        }
        generation.serverFailures.remove(message)
        generation.dohFallback.answered()
        // Another operator answers only while the primary fails: keep its
        // answers short, so every app asks the primary again once it is back.
        val foreign = foreignFallback(generation.provider.url, generation.client.fallbackHost)
        val reply = if (foreign) generation.cache.capTtls(answer, FOREIGN_FALLBACK_MAX_TTL) else answer
        // Never reused stale either: in the next outage it would outlive the 30 s.
        if (foreign) generation.cache.put(message, reply, FOREIGN_FALLBACK_MAX_TTL, staleOk = false)
        else generation.cache.put(message, reply)
        replyOrigin(DnsReplyOrigin.AUTHENTICATED)
        DnsDiagnosis.detail(protocol, "doh-fallback", if (foreign) "OK_FOREIGN" else "OK", SystemClock.elapsedRealtime() - started)
        QueryLog.record(DnsMessage.question(message), QueryStatus.OK,
            (SystemClock.elapsedRealtime() - queued).coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), -1,
            DnsMessage.rcode(reply), if (foreign) "${generation.client.fallbackHost} · Notfall" else generation.provider.name, "DoH")
        return DnsMessage.withId(reply, message)
    }

    /** RFC 8767: the last authenticated answer, with a 30 s TTL, beats SERVFAIL. */
    private fun staleAnswer(generation: ResolverGeneration, message: ByteArray,
        queued: Long, reason: String): ByteArray? {
        if (!current(generation)) return null
        val stale = generation.cache.getStale(message) ?: return null
        val elapsed = (SystemClock.elapsedRealtime() - queued).coerceAtLeast(0)
        val protocol = generation.provider.protocolName
        DnsDiagnosis.detail(protocol, "stale-answer", reason, elapsed)
        QueryLog.record(DnsMessage.question(message), QueryStatus.CACHED,
            elapsed.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), -1, DnsMessage.rcode(stale),
            generation.provider.name, protocol)
        return DnsMessage.withId(stale, message)
    }

    data class PendingUdp(val packet: UdpPacket, val queued: Long)
    private data class LocalReply(val answer: ByteArray?)

    /** Null means an upstream lookup is necessary; LocalReply(null) means drop. */
    private fun localReply(generation: ResolverGeneration, message: ByteArray, queued: Long): LocalReply? {
        if (!current(generation)) return LocalReply(null)
        val question = DnsMessage.question(message)
        val protocol = generation.provider.protocolName
        if (question == null || DnsMessage.isResponse(message) || u16(message, 4) != 1)
            return LocalReply(localFailure(generation, message, queued, "INVALID_QUERY"))
        if (!Blocklist.ready.value || Blocklist.damaged.value)
            return LocalReply(localFailure(generation, message, queued, "FILTER_UNAVAILABLE"))
        probes[question.name]?.let {
            it.set(true)
            return LocalReply(DnsMessage.errorReply(message, DnsMessage.RCODE_NXDOMAIN))
        }
        // A browser may resolve its own DoH endpoint through the system first.
        // Block known encrypted-DNS endpoint names before cache/filter lookup,
        // without blocking ordinary Google or other shared HTTPS services.
        if (DnsEgressPolicy.blockHost(question.name)) {
            val rcode = DnsMessage.RCODE_NXDOMAIN
            if (current(generation)) {
                QueryLog.record(question, QueryStatus.BLOCKED, 0, -1, rcode,
                    generation.provider.name, protocol, blockedBy = listOf("DNS-Umgehungsschutz"))
                DnsDiagnosis.query(protocol, QueryStatus.BLOCKED, 0, question, rcode)
                DnsDiagnosis.blockedService(protocol, question, listOf("DNS-Umgehungsschutz"))
            }
            return LocalReply(DnsMessage.errorReply(message, rcode))
        }
        Blocklist.localResponseCode(question, -1, protocol)?.let {
            if (current(generation)) DnsDiagnosis.query(protocol, QueryStatus.BLOCKED, 0, question, it)
            return LocalReply(DnsMessage.errorReply(message, it))
        }
        generation.cache.get(message)?.let {
            QueryLog.record(question, QueryStatus.CACHED, 0, -1, DnsMessage.rcode(it), generation.provider.name, protocol)
            return LocalReply(it)
        }
        generation.serverFailures.get(message)?.let {
            DnsDiagnosis.detail(protocol, "upstream-dns", "SERVFAIL_CACHE_HIT")
            QueryLog.record(question, QueryStatus.FAILED, 0, -1, DnsMessage.RCODE_SERVFAIL,
                generation.provider.name, protocol, failureSource = "CACHE", authenticatedResponse = it)
            return LocalReply(it)
        }
        return null
    }

    private fun resolveDns(generation: ResolverGeneration, message: ByteArray, queued: Long,
        replyOrigin: (DnsReplyOrigin) -> Unit = {}): ByteArray? {
        if (!current(generation)) return null
        localReply(generation, message, queued)?.let { return it.answer }
        val question = DnsMessage.question(message)
        val protocol = generation.provider.protocolName
        val start = SystemClock.elapsedRealtime()
        val queueMs = (start - queued).coerceAtLeast(0)
        val queueBudget = remainingDohBudget(queued, start)
        if (queueBudget == 0L) return localFailure(generation, message, queued, "QUEUE_DEADLINE")
        if (!current(generation)) return null
        if (queueMs >= 100) DnsDiagnosis.detail(protocol, "local-dns", "QUEUED", queueMs)
        // Leak/DNSSEC test pages fire hundreds of queries. While the resolver
        // refuses this client they would only prolong the block and crowd out
        // real lookups, so they get a local answer until DoT works again.
        if (diagnosticTestQuestion(message)) {
            if (generation.dohFallback.active()) return localFailure(generation, message, queued, "TEST_PAUSED")
            if (!generation.testPacer.allow()) return localFailure(generation, message, queued, "TEST_PACED")
        }
        // While DoT is known to fail, ask the same resolver over DoH first.
        if (generation.dohFallback.active())
            viaDohFallback(generation, message, queued, minOf(queueBudget, DOH_FALLBACK_FIRST_MS), replyOrigin)?.let { return it }
        val budget = remainingDohBudget(queued, SystemClock.elapsedRealtime())
        if (budget == 0L) return localFailure(generation, message, queued, "QUEUE_DEADLINE")
        val ticket = generation.healthy.begin()
        var status = QueryStatus.OK
        var failureSource: String? = null
        // RFC 8767 client response timer: with a stale answer at hand, do not
        // make the app wait the full budget during a resolver outage.
        val upstreamBudget = if (generation.cache.hasStale(message))
            minOf(budget, STALE_CLIENT_TIMEOUT_MS) else budget
        val answer = try {
            val upstreamQuery = if (diagnosticTestQuestion(message)) DnsMessage.withDiagnosticEdns(message) else message
            if (upstreamQuery !== message) DnsDiagnosis.detail(protocol, "edns-request", "DIAGNOSTIC_OPT_ADDED")
            generation.client.query(upstreamQuery, upstreamBudget).also {
                replyOrigin(DnsReplyOrigin.AUTHENTICATED)
                if (DnsMessage.rcode(it) == DnsMessage.RCODE_SERVFAIL) {
                    status = QueryStatus.FAILED
                    DnsDiagnosis.detail(protocol, "upstream-dns", "SERVER_FAILURE", SystemClock.elapsedRealtime() - start)
                    failureSource = "UPSTREAM"
                    if (current(generation)) {
                        generation.serverFailures.put(message, it)
                        checkServerFailure(generation)
                    }
                    // Unreachable authority only; DNSSEC and policy failures stay SERVFAIL.
                    if (staleAllowedAfterServfail(it))
                        staleAnswer(generation, message, queued, "SERVFAIL_UNREACHABLE")?.let { stale -> return stale }
                } else {
                    health(generation, ticket, true)
                    if (current(generation)) {
                        generation.serverFailures.remove(message)
                        generation.cache.put(message, it)
                    }
                }
            }
        } catch (failure: DotAdmissionTimeout) {
            // Local pressure is not proof of resolver failure and does not
            // schedule additional probes or make a coalesced group retry.
            // The DoH emergency path still gets whatever time is left.
            viaDohFallback(generation, message, queued,
                remainingDohBudget(queued, SystemClock.elapsedRealtime()), replyOrigin)?.let { return it }
            return localFailure(generation, message, queued, "DOT_ADMISSION_DEADLINE")
        } catch (failure: Exception) {
            val reason = failureReason(failure)
            DnsDiagnosis.detail(protocol, "upstream-dns", reason.name, SystemClock.elapsedRealtime() - start)
            // A deadline that only the shortened stale timer caused is not proof
            // that the resolver failed; it must not trigger recovery or alerts.
            val shortened = reason == DnsFailure.DEADLINE && upstreamBudget < budget
            if (!shortened) health(generation, ticket, false, reason)
            // RFC 8767: keep resolving in the background after the 1.8 s timer.
            if (shortened) refreshStale(generation, message)
            // DoT failed: the same resolver over DoH, briefly when a stale answer exists.
            val left = remainingDohBudget(queued, SystemClock.elapsedRealtime())
            viaDohFallback(generation, message, queued,
                if (shortened) minOf(left, DOH_FALLBACK_AFTER_STALE_MS) else left, replyOrigin)?.let { return it }
            // Followers fall back to the same stale answer via localFailure.
            staleAnswer(generation, message, queued, "RESOLVER")?.let { return it }
            replyOrigin(DnsReplyOrigin.RESOLVER_FAILURE)
            status = QueryStatus.FAILED
            failureSource = "RESOLVER"
            DnsMessage.servfail(message)
        }
        if (!current(generation)) return null
        QueryLog.record(question, status, (SystemClock.elapsedRealtime() - queued).coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
            -1, answer?.let(DnsMessage::rcode), generation.provider.name, protocol,
            failureSource = failureSource, authenticatedResponse = if (failureSource == "UPSTREAM") answer else null)
        return answer?.let { DnsMessage.withId(it, message) }
    }

    private fun diagnosticTestQuestion(message: ByteArray): Boolean {
        val name = DnsMessage.question(message)?.name ?: return false
        return dnssecTestKind(name) != null || diagnosisFailureGroup(name) == "LEAK_TEST"
    }

    private fun diagnosticClientReply(query: ByteArray, answer: ByteArray): ByteArray =
        if (diagnosticTestQuestion(query)) DnsMessage.diagnosticReplyForClient(query, answer) else answer

    private fun write(query: UdpPacket, answer: ByteArray, generation: ResolverGeneration? = null) {
        if (!alive.get()) return
        val clientAnswer = diagnosticClientReply(query.payload, answer)
        val payload = if (clientAnswer.size <= minOf(MTU - 28, DnsMessage.udpLimit(query.payload))) clientAnswer else
            DnsMessage.errorReply(query.payload, 0)?.apply { this[2] = (this[2].toInt() or 2).toByte() } ?: return
        emit(Packet.buildReply(query, DnsMessage.withId(payload, query.payload)), generation)
    }

    private fun emit(packet: ByteArray, generation: ResolverGeneration? = null) {
        if (!alive.get()) return
        var failure: IOException? = null
        var restart = false
        synchronized(output) {
            if (!alive.get() || (generation != null && resolver !== generation)) return
            try {
                output.write(packet)
                writeFailures.success()
            } catch (e: IOException) {
                if (alive.get()) {
                    failure = e
                    restart = writeFailures.failed()
                }
            }
        }
        // Never start teardown while holding the TUN output lock.
        failure?.let {
            DnsDiagnosis.route("tun-write-failed")
            if (restart) readerFailed(it)
            else Log.w(TAG, "Cannot write an answer to the tunnel", it)
        }
    }
}
