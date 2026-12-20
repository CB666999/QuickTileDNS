package com.rbn.qtsettings

import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.Settings
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import cc.skysparkle.sparkledns.Blocklist
import cc.skysparkle.sparkledns.DnsTransport
import cc.skysparkle.sparkledns.Prefs
import cc.skysparkle.sparkledns.isDot
import cc.skysparkle.sparkledns.DnsMessage
import cc.skysparkle.sparkledns.DohVpnService
import cc.skysparkle.sparkledns.QueryLog
import cc.skysparkle.sparkledns.QueryStatus
import com.rbn.qtsettings.feature.dns.domain.DnsTarget
import com.rbn.qtsettings.platform.shortcuts.SystemQuickActions
import com.rbn.qtsettings.platform.shortcuts.SystemQuickActionResult
import com.rbn.qtsettings.platform.dns.AndroidDnsSystemGateway
import com.rbn.qtsettings.platform.dns.SparkleBridge
import com.rbn.qtsettings.platform.dns.RecoveryLease
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_MODE
import com.rbn.qtsettings.utils.Constants.PRIVATE_DNS_SPECIFIER
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Inet4Address
import java.net.Inet6Address
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SparkleDnsInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext
    private fun shell(command: String) {
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
            .bufferedReader().use { it.readText() }
    }

    private fun awaitState(message: String, condition: () -> Boolean) {
        val deadline = SystemClock.elapsedRealtime() + 15000
        while (!condition()) {
            assertTrue(message, SystemClock.elapsedRealtime() < deadline)
            SystemClock.sleep(100)
        }
    }

    @Test fun independentDohStartsWithoutNativeHostname() {
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        // This scenario runs in the full instrumentation suite, not in the
        // packet-capture matrix's strict handover test.
        val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
        val resolver = app.contentResolver
        val oldMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val oldHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        val prefs = Prefs(app)
        val oldSelection = prefs.selectedDohId()
        val oldEnabled = SparkleBridge.enabled(app)
        var profile: String? = null
        shell("pm grant ${app.packageName} android.permission.WRITE_SECURE_SETTINGS")
        try {
            shell("appops set ${app.packageName} ACTIVATE_VPN allow")
            assertNull(VpnService.prepare(app))
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "off"))
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, null))
            assertTrue(prefs.saveDohProfile(null, "Independent NextDNS",
                "https://dns.nextdns.io/abc123"))
            profile = prefs.selectedDohId()
            SparkleBridge.setEnabled(app, true)
            assertTrue(SparkleBridge.startIndependent(app))
            awaitState("Independent DoH VPN failed to start") {
                DohVpnService.active.value?.url == "https://dns.nextdns.io/abc123" &&
                    cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }
            assertFalse(requireNotNull(DohVpnService.active.value).isDot)
            assertTrue(DohVpnService.checkSystemRoute())
            // The Samsung report contained a large blocked-query burst. A
            // live encrypted queue must not stall local decisions or replace
            // the active TUN. Only synthetic example.org names are used.
            val localDomain = "qt-local-lane-${java.util.UUID.randomUUID()}.example.org"
            Blocklist.ensureLoaded(app)
            val recordingBeforeBurst = QueryLog.recording
            val filteringBeforeBurst = Blocklist.enabled.value
            try {
                Blocklist.setEnabled(app, true)
                assertTrue(Blocklist.addCustom(app, localDomain))
                QueryLog.enableRecording(true)
                val route = requireNotNull(cm.activeNetwork)
                val localDns = InetAddress.getByAddress(byteArrayOf(10, 111, 222.toByte(), 2))
                DatagramSocket().use { socket ->
                    socket.connect(localDns, 53)
                    repeat(32) {
                        val payload = DnsMessage.buildQuery("qt-lane-${java.util.UUID.randomUUID()}.example.org")
                        socket.send(DatagramPacket(payload, payload.size, localDns, 53))
                    }
                    assertAuditLocalBlock(localDomain)
                    assertEquals("Local DNS burst replaced the active VPN", route, cm.activeNetwork)
                }
            } finally {
                Blocklist.removeCustom(app, localDomain)
                Blocklist.setEnabled(app, filteringBeforeBurst)
                QueryLog.enableRecording(recordingBeforeBurst)
            }
            assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            assertNull(Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
            assertTrue(SparkleBridge.stop(app))
            awaitState("Independent VPN did not stop") { !DohVpnService.startingOrActive }
            assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            assertNull(Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
        } finally {
            SparkleBridge.stop(app)
            awaitState("VPN cleanup failed") { !DohVpnService.startingOrActive }
            SparkleBridge.setEnabled(app, oldEnabled)
            profile?.let { prefs.deleteDohProfile(it) }
            prefs.chooseDohProfile(oldSelection)
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, oldHost)
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, oldMode)
        }
    }

    @Test fun unifiedNamedProfileSwitchesWithNativeProviderAndRetainsLocalFilter() {
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
        val resolver = app.contentResolver
        val oldMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val oldHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        val prefs = Prefs(app)
        val oldSelection = prefs.selectedDohId()
        val oldEnabled = SparkleBridge.enabled(app)
        val oldChoice = prefs.transportChoice("dns.quad9.net")
        val domain = "unified-filter.example.org"
        var profile: String? = null
        shell("pm grant ${app.packageName} android.permission.WRITE_SECURE_SETTINGS")
        try {
            shell("appops set ${app.packageName} ACTIVATE_VPN allow")
            assertNull(VpnService.prepare(app))
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "off")
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, null)
            assertTrue(prefs.saveDohProfile(null, "Unified NextDNS", "https://dns.nextdns.io/abc123"))
            val id = requireNotNull(prefs.selectedDohId())
            profile = id
            Blocklist.ensureLoaded(app)
            assertTrue(Blocklist.addCustom(app, domain))
            QueryLog.enableRecording(true)
            val named = DnsTarget.Hostname("https://dns.nextdns.io/abc123", id)
            val native = DnsTarget.Hostname("dns.quad9.net")
            assertTrue(prefs.setTransport(native.value, DnsTransport.DOT))
            val gateway = AndroidDnsSystemGateway(app)
            val auditStorage = app.getSharedPreferences("audit-repeat-doh", android.content.Context.MODE_PRIVATE)
            auditStorage.edit().clear().commit()
            val automation = com.rbn.qtsettings.feature.automation.data.AutomationSettingsStore(auditStorage)
            automation.setNetworkTypeDetectionEnabled(true)
            automation.setNetworkDnsTarget(false, com.rbn.qtsettings.utils.Constants.DNS_MODE_DOH, id)
            // Repeated same-profile requests can arrive before route validation.
            // Their request ID must not be retired or replaced.
            assertTrue(gateway.apply(named))
            val request = requireNotNull(SparkleBridge.activeRequestId(app))
            repeat(3) {
                assertTrue(gateway.apply(named))
                assertTrue(com.rbn.qtsettings.platform.automation.NetworkDnsAutomation.apply(app, automation,
                    com.rbn.qtsettings.data.DetectedNetworkState(com.rbn.qtsettings.utils.Constants.NETWORK_TYPE_MOBILE)))
                assertEquals(request, SparkleBridge.activeRequestId(app))
            }
            auditStorage.edit().clear().commit()
            assertEquals(SystemQuickActionResult.SUCCESS, kotlinx.coroutines.runBlocking {
                SystemQuickActions.setActiveProvider(app, named)
            })
            assertEquals(named, AndroidDnsSystemGateway(app).read())
            assertTrue(DohVpnService.checkSystemRoute())
            val originalNetwork = requireNotNull(cm.activeNetwork)
            // Exercise actual duplicate service deliveries, not only the gateway's
            // deduplication. Re-establishing the TUN changes its Android Network ID.
            repeat(3) {
                app.startForegroundService(android.content.Intent(app, DohVpnService::class.java)
                    .setAction(DohVpnService.ACTION_START))
            }
            SystemClock.sleep(3500)
            assertEquals("Duplicate START replaced VPN interface", originalNetwork, cm.activeNetwork)
            assertEquals("Duplicate START replaced request", request, SparkleBridge.activeRequestId(app))
            assertTrue(DohVpnService.checkSystemRoute())
            assertAuditLocalBlock("first.$domain")
            // Starting a filtered native hostname from the existing Off state
            // must not briefly enable global strict DNS on the new VPN.
            val nativeModes = java.util.Collections.synchronizedList(mutableListOf<String?>())
            val modeObserver = object : android.database.ContentObserver(android.os.Handler(android.os.Looper.getMainLooper())) {
                override fun onChange(selfChange: Boolean) {
                    nativeModes.add(Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
                }
            }
            resolver.registerContentObserver(Settings.Global.getUriFor(PRIVATE_DNS_MODE), false, modeObserver)
            try {
                assertEquals("Standalone DoH to filtered DoT", SystemQuickActionResult.SUCCESS,
                    kotlinx.coroutines.runBlocking { SystemQuickActions.setActiveProvider(app, native, predefined = true) })
                assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
                assertEquals(native.value, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
                assertFalse("Filtered DoT startup briefly enabled strict native DNS", nativeModes.contains("hostname"))
            } finally {
                resolver.unregisterContentObserver(modeObserver)
            }
            assertNull(prefs.selectedDohId())
            assertTrue(requireNotNull(DohVpnService.active.value).isDot)
            assertTrue(DohVpnService.checkSystemRoute())
            assertAuditLocalBlock("second.$domain")
            assertEquals(SystemQuickActionResult.SUCCESS, kotlinx.coroutines.runBlocking {
                SystemQuickActions.setActiveProvider(app, named)
            })
            assertEquals(named, AndroidDnsSystemGateway(app).read())
            assertTrue(DohVpnService.checkSystemRoute())
            assertAuditLocalBlock("third.$domain")
            val sustainedFailure = if (InstrumentationRegistry.getArguments().getString("extendedAudit") == "true") {
                val independentFailure = auditIndependentUid()
                val rawFailure = sustainedDohAudit(cm, domain)
                rawFailure ?: independentFailure
            } else null
            assertEquals(SystemQuickActionResult.SUCCESS, SystemQuickActions.setDnsMode(app, "off"))
            assertEquals("Off must be committed before returning success", "off",
                Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            assertNull(prefs.selectedDohId())
            awaitState("Unified profile did not stop") {
                !DohVpnService.startingOrActive && SparkleBridge.requestId(app) == null
            }
            assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            assertEquals(DnsTarget.Off, AndroidDnsSystemGateway(app).read())
            sustainedFailure?.let { throw it }
        } finally {
            SparkleBridge.stop(app)
            awaitState("Unified VPN cleanup") { !DohVpnService.startingOrActive }
            SparkleBridge.setEnabled(app, oldEnabled)
            if (oldChoice == null) prefs.clearTransportChoice("dns.quad9.net") else prefs.setTransport("dns.quad9.net", oldChoice)
            profile?.let { prefs.deleteDohProfile(it) }
            prefs.chooseDohProfile(oldSelection)
            Blocklist.removeCustom(app, domain)
            QueryLog.enableRecording(false)
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, oldHost)
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, oldMode)
            shell("appops set ${app.packageName} ACTIVATE_VPN default")
        }
    }

    /**
     * Opt-in audit: exercise the exact privileged path used by launcher shortcuts.
     * Each transport is checked against its real resolver URL, local filter and route.
     */
    @Test fun auditAllProviderTransportSwitches() {
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("extendedAudit") == "true")
        val hosts = listOf("dns.adguard-dns.com", "one.one.one.one", "abc123.dns.nextdns.io", "dns.quad9.net")
        val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
        var originalNetwork: android.net.Network? = null
        var originalRequest: String? = null
        fun assertSameTunnel(host: String) {
            val network = requireNotNull(cm.activeNetwork)
            val request = requireNotNull(SparkleBridge.activeRequestId(app))
            if (originalNetwork == null) {
                originalNetwork = network
                originalRequest = request
            } else {
                assertEquals("Provider change must retain the VPN network", originalNetwork, network)
                assertEquals("Provider change must retain the VPN request", originalRequest, request)
            }
            assertEquals("off", Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE))
            assertEquals(host, Settings.Global.getString(app.contentResolver, PRIVATE_DNS_SPECIFIER))
        }
        fun assertActualResolver(provider: cc.skysparkle.sparkledns.DohProvider) {
            val domain = "qt-switch-" + java.util.UUID.randomUUID() + ".example.org"
            // The unique name must reach the newly selected resolver through the existing TUN.
            runCatching { java.net.InetAddress.getAllByName(domain) }
            val entry = QueryLog.snapshot().firstOrNull {
                it.domain == domain && it.status == cc.skysparkle.sparkledns.QueryStatus.OK
            }
            assertNotNull("Fresh system DNS query must reach the new encrypted resolver", entry)
            assertEquals(provider.name, entry!!.resolver)
            assertEquals(if (provider.isDot) "DoT" else "DoH", entry.protocol)
        }
        val resolver = app.contentResolver
        val oldMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val oldHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        val prefs = Prefs(app)
        val oldSelection = prefs.selectedDohId()
        val oldEnabled = SparkleBridge.enabled(app)
        val choices = hosts.associateWith { prefs.transportChoice(it) }
        val domain = "audit-filter.example.org"
        shell("pm grant ${app.packageName} android.permission.WRITE_SECURE_SETTINGS")
        try {
            shell("appops set ${app.packageName} ACTIVATE_VPN allow")
            assertNull(VpnService.prepare(app))
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "off"))
            assertTrue(prefs.chooseDohProfile(null))
            assertTrue(SparkleBridge.setKeepStrict(app, false))
            Blocklist.ensureLoaded(app)
            assertTrue(Blocklist.addCustom(app, domain))
            Blocklist.setEnabled(app, true)
            SparkleBridge.setEnabled(app, true)
            QueryLog.enableRecording(true)
            // Two complete rounds, alternating providers and switching the
            // protocol for the same provider without restarting the app.
            repeat(2) { round ->
                for ((index, host) in hosts.withIndex()) {
                    val protocols = if (round == 0) listOf(DnsTransport.DOH, DnsTransport.DOT)
                        else listOf(DnsTransport.DOT, DnsTransport.DOH)
                    for (transport in protocols) {
                        val expected = requireNotNull(if (transport == DnsTransport.DOT)
                            cc.skysparkle.sparkledns.ResolverCatalog.dot(host) else prefs.httpsProvider(host))
                        assertEquals("Provider ${index + 1} $transport round ${round + 1}",
                            SystemQuickActionResult.SUCCESS, kotlinx.coroutines.runBlocking {
                                SystemQuickActions.setActiveDnsTransport(app, host, transport)
                            })
                        val actual = requireNotNull(DohVpnService.active.value)
                        assertEquals(expected.url, actual.url)
                        assertEquals(transport == DnsTransport.DOT, actual.isDot)
                        assertTrue("Actual VPN DNS route", DohVpnService.checkSystemRoute())
                        assertSameTunnel(host)
                        assertActualResolver(actual)
                        assertAuditLocalBlock("cycle-${round}-${index}-${transport.name.lowercase()}.$domain")
                        val client = cc.skysparkle.sparkledns.DohClient(app, actual)
                        try {
                            val answer = client.query(DnsMessage.buildQuery("example.org"))
                            assertEquals("Encrypted provider query", 0, DnsMessage.rcode(answer))
                            assertTrue("No IPv4 answer", (answer[6].toInt() and 255) != 0 || (answer[7].toInt() and 255) != 0)
                        } finally { client.shutdown() }
                        android.util.Log.i("QtAudit", "provider=${index + 1} protocol=$transport round=${round + 1} routeAndDns=ok")
                    }
                }
            }
            // The ordinary UI/tile gateway must use the same live transaction.
            val gateway = AndroidDnsSystemGateway(app)
            val named = hosts[0]
            val namedExpected = requireNotNull(prefs.provider(named))
            assertTrue("Ordinary named selection accepted", gateway.apply(DnsTarget.Hostname(named)))
            awaitState("Ordinary named selection confirmed") { DohVpnService.active.value?.url == namedExpected.url }
            assertSameTunnel(named)
            assertActualResolver(namedExpected)

            // The previous run failed specifically on the Cloudflare
            // DoH -> DoT transition. Repeat it three more times on the same
            // running app, without weakening any of the original 16 checks.
            val cloudflare = hosts[1]
            repeat(3) { iteration ->
                for (transport in listOf(DnsTransport.DOH, DnsTransport.DOT)) {
                    val expected = requireNotNull(if (transport == DnsTransport.DOT)
                        cc.skysparkle.sparkledns.ResolverCatalog.dot(cloudflare) else prefs.httpsProvider(cloudflare))
                    assertEquals("Cloudflare repeat ${iteration + 1} $transport",
                        SystemQuickActionResult.SUCCESS, kotlinx.coroutines.runBlocking {
                            SystemQuickActions.setActiveDnsTransport(app, cloudflare, transport)
                        })
                    val actual = requireNotNull(DohVpnService.active.value)
                    assertEquals(expected.url, actual.url)
                    assertEquals(transport == DnsTransport.DOT, actual.isDot)
                    assertTrue("Cloudflare verified VPN route", DohVpnService.checkSystemRoute())
                    assertSameTunnel(cloudflare)
                    assertActualResolver(actual)
                    assertAuditLocalBlock("cloudflare-repeat-$iteration-${transport.name.lowercase()}.$domain")
                    val client = cc.skysparkle.sparkledns.DohClient(app, actual)
                    try {
                        val answer = client.query(DnsMessage.buildQuery("example.org"))
                        assertEquals("Cloudflare encrypted query", 0, DnsMessage.rcode(answer))
                        assertTrue("No IPv4 answer", (answer[6].toInt() and 255) != 0 || (answer[7].toInt() and 255) != 0)
                    } finally { client.shutdown() }
                    android.util.Log.i("QtAudit", "cloudflareRepeat=${iteration + 1} protocol=$transport routeAndDns=ok")
                }
            }
            assertConcurrentDotQueries(cm)
            assertTrue("Stop must restore the latest selected native hostname", SparkleBridge.stop(app))
            awaitState("Latest native DNS not restored") { !DohVpnService.startingOrActive &&
                Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == "hostname" }
            assertEquals(cloudflare, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
            assertEquals(SystemQuickActionResult.SUCCESS, SystemQuickActions.setDnsMode(app, "off"))
            awaitState("Explicit Off did not release VPN") { !DohVpnService.startingOrActive }
            assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
        } finally {
            SparkleBridge.stop(app)
            awaitState("Audit VPN cleanup") { !DohVpnService.startingOrActive }
            SparkleBridge.setEnabled(app, oldEnabled)
            choices.forEach { (host, previous) ->
                if (previous == null) prefs.clearTransportChoice(host) else prefs.setTransport(host, previous)
            }
            prefs.chooseDohProfile(oldSelection)
            QueryLog.enableRecording(false)
            Blocklist.removeCustom(app, domain)
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, oldHost)
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, oldMode)
            shell("appops set ${app.packageName} ACTIVATE_VPN default")
        }
    }

    /** Exercise real emulator Wi-Fi/cellular transitions and a stored automation rule. */
    @Test fun auditWifiMobileAutomationAndHandover() {
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("extendedAudit") == "true")
        val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
        val resolver = app.contentResolver
        val oldMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val oldHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        val prefs = Prefs(app)
        val oldSelection = prefs.selectedDohId()
        val oldEnabled = SparkleBridge.enabled(app)
        val oldStrict = SparkleBridge.keepStrict(app)
        val dotHost = "one.one.one.one"
        val oldDotChoice = prefs.transportChoice(dotHost)
        val domain = "audit-handover.example.org"
        var profile: String? = null
        val storage = app.getSharedPreferences("audit-automation-fixture", android.content.Context.MODE_PRIVATE)
        val automation = com.rbn.qtsettings.feature.automation.data.AutomationSettingsStore(storage)
        val mobile = com.rbn.qtsettings.utils.Constants.NETWORK_TYPE_MOBILE
        val wifi = com.rbn.qtsettings.utils.Constants.NETWORK_TYPE_WIFI
        fun physical(transport: Int) = cm.allNetworks.any { network ->
            val caps = cm.getNetworkCapabilities(network)
            caps?.hasTransport(transport) == true &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }
        fun awaitPhysical(transport: Int, absent: Int? = null) {
            val deadline = SystemClock.elapsedRealtime() + 45000
            while (!physical(transport) || (absent != null && physical(absent))) {
                if (SystemClock.elapsedRealtime() >= deadline) {
                    val state = cm.allNetworks.mapNotNull { cm.getNetworkCapabilities(it) }.joinToString {
                        "wifi=${it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)} " +
                            "cellular=${it.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)} " +
                            "validated=${it.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)} " +
                            "notVpn=${it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)}"
                    }
                    fail("Expected physical network $transport (absent $absent) did not become available: $state")
                }
                SystemClock.sleep(250)
            }
        }
        var cellularRequest: ConnectivityManager.NetworkCallback? = null
        fun releaseCellular() {
            cellularRequest?.let { cm.unregisterNetworkCallback(it) }
            cellularRequest = null
        }
        fun requestCellular() {
            check(cellularRequest == null)
            val callback = object : ConnectivityManager.NetworkCallback() {}
            cm.requestNetwork(android.net.NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(), callback)
            cellularRequest = callback
        }
        fun apply(type: String) {
            assertTrue(com.rbn.qtsettings.platform.automation.NetworkDnsAutomation.apply(app, automation,
                com.rbn.qtsettings.data.DetectedNetworkState(type)))
        }
        shell("pm grant ${app.packageName} android.permission.WRITE_SECURE_SETTINGS")
        try {
            shell("appops set ${app.packageName} ACTIVATE_VPN allow")
            assertNull(VpnService.prepare(app))
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "off"))
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, null))
            assertTrue(prefs.saveDohProfile(null, "Audit NextDNS", "https://dns.nextdns.io/abc123"))
            val id = requireNotNull(prefs.selectedDohId())
            profile = id
            Blocklist.ensureLoaded(app)
            assertTrue(Blocklist.addCustom(app, domain))
            Blocklist.setEnabled(app, true)
            QueryLog.enableRecording(true)
            automation.setNetworkTypeDetectionEnabled(true)
            automation.setNetworkDnsTarget(true, "off", null)
            automation.setNetworkDnsTarget(false, com.rbn.qtsettings.utils.Constants.DNS_MODE_DOH, id)
            shell("svc wifi enable")
            awaitState("Wi-Fi must validate before disabling cellular") {
                physical(NetworkCapabilities.TRANSPORT_WIFI)
            }
            shell("svc data disable")
            awaitPhysical(NetworkCapabilities.TRANSPORT_WIFI, NetworkCapabilities.TRANSPORT_CELLULAR)
            apply(wifi)
            assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            repeat(2) { round ->
                // Make-before-break: request the actual cellular bearer before
                // removing the validated Wi-Fi path rather than relying on netd
                // to bring cellular up after all connectivity has been lost.
                shell("svc data enable")
                requestCellular()
                awaitPhysical(NetworkCapabilities.TRANSPORT_CELLULAR)
                shell("svc wifi disable")
                awaitPhysical(NetworkCapabilities.TRANSPORT_CELLULAR, NetworkCapabilities.TRANSPORT_WIFI)
                apply(mobile)
                awaitState("Mobile DoH did not activate") {
                    DohVpnService.active.value?.url == "https://dns.nextdns.io/abc123"
                }
                assertTrue(DohVpnService.checkSystemRoute())
                assertAuditLocalBlock("mobile-$round.$domain")
                val liveVpn = requireNotNull(cm.activeNetwork)
                assertNull(Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
                // Move to Wi-Fi while the tunnel is still running, then apply
                // the Wi-Fi Off rule. Confirm there is no stale VPN route.
                shell("svc wifi enable")
                shell("cmd wifi connect-network AndroidWifi open")
                awaitPhysical(NetworkCapabilities.TRANSPORT_WIFI)
                releaseCellular()
                shell("svc data disable")
                awaitPhysical(NetworkCapabilities.TRANSPORT_WIFI, NetworkCapabilities.TRANSPORT_CELLULAR)
                // Check the still-running tunnel across the actual bearer switch,
                // before changing the Wi-Fi rule to Off.
                awaitState("DoH route not recovered on Wi-Fi") {
                    cm.activeNetwork == liveVpn && DohVpnService.active.value != null &&
                        DohVpnService.checkSystemRoute()
                }
                assertAuditLocalBlock("wifi-live-$round.$domain")
                auditIndependentUid(listOf(false), DohVpnService.active.value?.name)?.let { throw it }
                android.util.Log.i("QtAudit", "handoverRound=${round + 1} liveDoh=ok")
                apply(wifi)
                assertNull("Off automation must clear the old selection synchronously", prefs.selectedDohId())
                assertEquals("Off automation must commit mode synchronously", "off",
                    Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
                awaitState("Wi-Fi Off rule did not release VPN") { !DohVpnService.startingOrActive }
                assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
                assertNull(Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
                android.util.Log.i("QtAudit", "handoverRound=${round + 1} mobileDohWifiOff=ok")
            }
            // DoT's persistent TLS lanes must reconnect after actual bearer loss
            // without replacing the verified TUN or falling back to plain DNS.
            assertTrue(prefs.chooseDohProfile(null))
            assertTrue(SparkleBridge.setKeepStrict(app, false))
            SparkleBridge.setEnabled(app, true)
            assertEquals(SystemQuickActionResult.SUCCESS, kotlinx.coroutines.runBlocking {
                SystemQuickActions.setActiveDnsTransport(app, dotHost, DnsTransport.DOT)
            })
            val dotNetwork = requireNotNull(cm.activeNetwork)
            val dotProvider = requireNotNull(DohVpnService.active.value)
            val dotRequest = requireNotNull(SparkleBridge.activeRequestId(app))
            assertConcurrentDotQueries(cm)
            shell("svc data enable")
            requestCellular()
            awaitPhysical(NetworkCapabilities.TRANSPORT_CELLULAR)
            shell("svc wifi disable")
            awaitPhysical(NetworkCapabilities.TRANSPORT_CELLULAR, NetworkCapabilities.TRANSPORT_WIFI)
            awaitState("DoT failed after Wi-Fi loss") {
                cm.activeNetwork == dotNetwork && DohVpnService.active.value?.isDot == true &&
                    DohVpnService.checkSystemRoute()
            }
            assertEquals(dotRequest, SparkleBridge.activeRequestId(app))
            assertConcurrentDotQueries(cm)
            auditIndependentUid(listOf(false), dotProvider.name, "DoT")?.let { throw it }
            assertAuditLocalBlock("dot-mobile.$domain")
            shell("svc wifi enable")
            shell("cmd wifi connect-network AndroidWifi open")
            awaitPhysical(NetworkCapabilities.TRANSPORT_WIFI)
            releaseCellular()
            shell("svc data disable")
            awaitPhysical(NetworkCapabilities.TRANSPORT_WIFI, NetworkCapabilities.TRANSPORT_CELLULAR)
            awaitState("DoT failed after cellular loss") {
                cm.activeNetwork == dotNetwork && DohVpnService.active.value?.isDot == true &&
                    DohVpnService.checkSystemRoute()
            }
            assertEquals(dotRequest, SparkleBridge.activeRequestId(app))
            assertConcurrentDotQueries(cm)
            auditIndependentUid(listOf(false), dotProvider.name, "DoT")?.let { throw it }
            assertAuditLocalBlock("dot-wifi.$domain")
            android.util.Log.i("QtAudit", "handoverDot=ok directions=2")
        } finally {
            SparkleBridge.stop(app)
            releaseCellular()
            awaitState("Handover cleanup") { !DohVpnService.startingOrActive }
            SparkleBridge.setEnabled(app, oldEnabled)
            SparkleBridge.setKeepStrict(app, oldStrict)
            if (oldDotChoice == null) prefs.clearTransportChoice(dotHost) else prefs.setTransport(dotHost, oldDotChoice)
            profile?.let { prefs.deleteDohProfile(it) }
            prefs.chooseDohProfile(oldSelection)
            QueryLog.enableRecording(false)
            Blocklist.removeCustom(app, domain)
            storage.edit().clear().commit()
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, oldHost)
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, oldMode)
            shell("svc data enable")
            shell("svc wifi enable")
            shell("appops set ${app.packageName} ACTIVATE_VPN default")
        }
    }

    // The test APK receiver runs in its own application UID, not the VPN owner's
    // instrumentation UID. Shell-only permission and synthetic names keep this diagnostic
    // isolated from release code and arbitrary external lookups.
    private fun auditIndependentUid(explicitModes: List<Boolean> = listOf(false, true),
        expectedProvider: String? = null, expectedProtocol: String = "DoH"): AssertionError? {
        assertTrue("Independent DNS audit requires query recording", QueryLog.recording)
        val testPackage = instrumentation.context.packageName
        var failure: AssertionError? = null
        for (explicit in explicitModes) {
            val name = "qt-upstream-${java.util.UUID.randomUUID()}.example.org"
            val command = "am broadcast -n $testPackage/com.rbn.qtsettings.IndependentDnsAuditReceiver " +
                "--es domain $name --ez explicit $explicit"
            val result = runCatching {
                ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command))
                    .bufferedReader().use { it.readText().trim().replace('\n', ' ') }
            }.getOrElse { "receiver unavailable: ${it.javaClass.simpleName}" }
            val uid = Regex("uid=(\\d+)").find(result)?.groupValues?.get(1)?.toIntOrNull()
            val independent = uid != null && uid != android.os.Process.myUid()
            val rcode = Regex("rcode=(\\d+)").find(result)?.groupValues?.get(1)?.toIntOrNull()
            val activeVpn = result.contains("activeVpn=true")
            fun reachedTunnel(): Boolean = QueryLog.snapshot().any {
                it.domain == name && it.type == DnsResolver.TYPE_A && it.status == QueryStatus.OK &&
                    it.protocol.equals(expectedProtocol, true) && (expectedProvider == null || it.resolver == expectedProvider)
            }
            val deadline = SystemClock.elapsedRealtime() + 2000
            while (independent && activeVpn && !reachedTunnel() &&
                SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(50)
            val reached = reachedTunnel()
            val diagnostic = "independentUid=$independent explicit=$explicit activeVpn=$activeVpn " +
                "reachedTunnel=$reached rcode=${rcode ?: "none"}"
            android.util.Log.i("QtAudit", diagnostic)
            if ((!independent || !activeVpn || !reached || rcode !in listOf(0, 3)) &&
                failure == null) failure = AssertionError(diagnostic)
        }
        return failure
    }

    /** Exercise ordinary DNS, the VPN owner's explicitly bound resolver, and the same
     * raw API with default routing from an independent application UID. The owner
     * is privileged to bypass its own VPN; a null Network in that process gave
     * cleartext egress even on 2.5.16. Never send that unbound owner query in
     * production. Independent default routing is mandatory and covered by PCAP.
     * Each name is unique and synthetic; no profile details or DNS data are published.
     */
    private fun sustainedDohAudit(cm: ConnectivityManager, localDomain: String): AssertionError? {
        val provider = requireNotNull(DohVpnService.active.value)
        assertFalse(provider.isDot)
        val network = requireNotNull(cm.activeNetwork)
        fun assertRoute() {
            assertEquals("VPN network changed during sustained DNS audit", network, cm.activeNetwork)
            assertTrue(cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
            assertEquals(listOf("10.111.222.2"), cm.getLinkProperties(network)?.dnsServers?.map { it.hostAddress })
            assertEquals(provider.url, DohVpnService.active.value?.url)
        }
        fun matching(domain: String) = QueryLog.snapshot().filter { it.domain == domain }
        fun reachedDoh(domain: String) = matching(domain).any {
            it.type == DnsResolver.TYPE_A && it.status == QueryStatus.OK &&
                it.resolver == provider.name && it.protocol.equals("DoH", ignoreCase = true)
        }
        fun summary(domain: String) = matching(domain).joinToString(",") {
            "type=${it.type},status=${it.status},rcode=${it.rcode}," +
                "providerMatches=${it.resolver == provider.name},doh=${it.protocol.equals("DoH", true)}"
        }.ifEmpty { "no tunnel log entry" }
        fun queryOn(network: android.net.Network, domain: String): Int {
            val result = CompletableFuture<Int>()
            val cancel = android.os.CancellationSignal()
            try {
                DnsResolver.getInstance().query(
                    network, domain, DnsResolver.TYPE_A, DnsResolver.FLAG_NO_CACHE_LOOKUP or DnsResolver.FLAG_NO_CACHE_STORE,
                    Executor { it.run() }, cancel, object : DnsResolver.Callback<List<InetAddress>> {
                        override fun onAnswer(answer: List<InetAddress>, rcode: Int) { result.complete(rcode) }
                        override fun onError(error: DnsResolver.DnsException) { result.completeExceptionally(error) }
                    }
                )
                return result.get(15, TimeUnit.SECONDS)
            } finally { cancel.cancel() }
        }
        fun name() = "qt-upstream-${java.util.UUID.randomUUID()}.example.org"
        fun checkNormal() {
            val nativeName = name()
            val task = java.util.concurrent.FutureTask<Unit> {
                // Unique synthetic negative names may legitimately throw UnknownHostException.
                // The actual encrypted A-query log, not Java's return value alone, proves routing.
                try { InetAddress.getAllByName(nativeName) } catch (_: java.net.UnknownHostException) { }
                Unit
            }
            Thread(task, "audit-system-dns").apply { isDaemon = true }.start()
            try { task.get(15, TimeUnit.SECONDS) } finally { task.cancel(true) }
            awaitState("Ordinary DNS did not reach selected encrypted resolver") { reachedDoh(nativeName) }
        }
        QueryLog.enableRecording(true)
        val start = SystemClock.elapsedRealtime()
        var rawFailure: AssertionError? = null
        var independentPasses = 0
        var boundPasses = 0
        for (index in 0 until 50) {
            val scheduled = start + index * 2000L
            val remaining = scheduled - SystemClock.elapsedRealtime()
            if (remaining > 0) SystemClock.sleep(remaining)
            assertRoute()
            checkNormal()
            val boundName = name()
            val bound = runCatching { queryOn(network, boundName) }
            try {
                assertTrue("Unexpected explicitly bound DNS response $index", bound.getOrNull()?.let { it in listOf(0, 3) } == true)
                awaitState("Bound DNS query $index did not reach selected encrypted resolver") { reachedDoh(boundName) }
                boundPasses++
            } catch (failure: AssertionError) {
                val diagnostic = "boundIndex=$index rcode=${bound.getOrNull()} log=${summary(boundName)}"
                android.util.Log.e("QtAudit", diagnostic)
                if (rawFailure == null) rawFailure = AssertionError(diagnostic, failure)
            }
            // Each default-network query comes from a distinct application UID.
            // Stop additional raw probes after an actual failure, but finish ordinary
            // and explicit-network DNS checks to preserve the diagnostic evidence.
            if (rawFailure == null) {
                val failure = auditIndependentUid(listOf(false), provider.name)
                if (failure == null) independentPasses++ else rawFailure = failure
            }
            assertRoute()
            if (index % 10 == 0) assertAuditLocalBlock("sustained-$index.$localDomain")
        }
        val elapsed = SystemClock.elapsedRealtime() - start
        assertTrue("Sustained DNS test was too short", elapsed >= 98_000)
        for (tag in listOf("QtAudit", "QtWeekly")) {
            android.util.Log.i(tag, "sustainedNormalDoh=ok queries=50 elapsedMs=$elapsed")
            android.util.Log.i(tag, "sustainedIndependentDoh=${if (independentPasses == 50) "ok" else "failed"} queries=$independentPasses elapsedMs=$elapsed")
            android.util.Log.i(tag, "sustainedBoundDoh=${if (boundPasses == 50) "ok" else "failed"} queries=$boundPasses elapsedMs=$elapsed")
            if (rawFailure == null && independentPasses == 50 && boundPasses == 50) {
                android.util.Log.i(tag, "sustainedDoh=ok queries=50 elapsedMs=$elapsed")
            }
        }
        return rawFailure
    }

    /** Uncached parallel DNS through the actual TUN; not through a test-owned
     * DoT client. Each result must be recorded under the selected encrypted provider. */
    private fun assertConcurrentDotQueries(cm: ConnectivityManager, count: Int = 12) {
        assertTrue("Parallel DoT audit requires query recording", QueryLog.recording)
        val provider = requireNotNull(DohVpnService.active.value)
        assertTrue(provider.isDot)
        val network = requireNotNull(cm.activeNetwork)
        val requests = List(count) {
            val name = "qt-upstream-" + java.util.UUID.randomUUID() + ".example.org"
            Triple(name, CompletableFuture<Int>(), android.os.CancellationSignal())
        }
        val started = SystemClock.elapsedRealtime()
        try {
            for ((name, answer, cancel) in requests) {
                DnsResolver.getInstance().query(
                    network, name, DnsResolver.TYPE_A,
                    DnsResolver.FLAG_NO_CACHE_LOOKUP or DnsResolver.FLAG_NO_CACHE_STORE,
                    Executor { it.run() }, cancel,
                    object : DnsResolver.Callback<List<InetAddress>> {
                        override fun onAnswer(addresses: List<InetAddress>, rcode: Int) { answer.complete(rcode) }
                        override fun onError(error: DnsResolver.DnsException) { answer.completeExceptionally(error) }
                    }
                )
            }
            val deadline = started + 15_000
            for ((name, answer, _) in requests) {
                val rcode = answer.get((deadline - SystemClock.elapsedRealtime()).coerceAtLeast(1), TimeUnit.MILLISECONDS)
                assertTrue("Concurrent encrypted DNS failed", rcode in listOf(0, 3))
                assertTrue("Parallel query did not reach the selected DoT resolver", QueryLog.snapshot().any {
                    it.domain == name && it.type == DnsResolver.TYPE_A && it.status == QueryStatus.OK &&
                        it.protocol == "DoT" && it.resolver == provider.name
                })
            }
            assertEquals("Concurrent queries changed the VPN", network, cm.activeNetwork)
            android.util.Log.i("QtAudit", "parallelDot=ok queries=$count elapsedMs=${SystemClock.elapsedRealtime() - started}")
        } finally {
            requests.forEach { it.third.cancel() }
        }
    }

    private fun assertAuditLocalBlock(domain: String) {
        val external = InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
        for (type in listOf(1, 28, 65)) {
            val query = DnsMessage.buildQuery(domain, type)
            DatagramSocket().use { socket ->
                socket.soTimeout = 5000
                socket.connect(external, 53)
                socket.send(DatagramPacket(query, query.size, external, 53))
                val reply = DatagramPacket(ByteArray(4096), 4096)
                socket.receive(reply)
                assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(reply.data))
                assertEquals(domain, DnsMessage.question(reply.data)?.name)
            }
        }
        awaitState("Local audit block not recorded") {
            QueryLog.snapshot().filter { it.domain == domain && it.status == QueryStatus.BLOCKED }
                .map { it.type }.toSet().containsAll(listOf(1, 28, 65))
        }
    }

    @Test fun emulatorFullRoutingLocalDnsAndRestore() {
        // Only change app-ops on the disposable AOSP emulator.
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
        val resolver = app.contentResolver
        val oldMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val oldHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        val gateway = AndroidDnsSystemGateway(app)
        val oldStrict = SparkleBridge.keepStrict(app)
        val target = DnsTarget.Hostname("abc123.dns.nextdns.io")
        val prefs = Prefs(app)
        val previousTransport = prefs.transportChoice(target.value)
        val transport = if (InstrumentationRegistry.getArguments().getString("transport") == "dot")
            DnsTransport.DOT else DnsTransport.DOH
        val domain = "local-block.example.org"
        val dns = InetAddress.getByName("10.111.222.2")
        shell("pm grant ${app.packageName} android.permission.WRITE_SECURE_SETTINGS")
        try {
            shell("appops set ${app.packageName} ACTIVATE_VPN allow")
            assertNull(VpnService.prepare(app))
            val weekly = InstrumentationRegistry.getArguments().getString("weekly") == "true"
            if (weekly) {
                // Establish that the emulator and the exact native upstream actually work
                // before changing VPN routing. Never bypass strict DNS for this control.
                assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, target.value))
                assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "hostname"))
                verifyRestoredDns(cm, target.value, "baseline", "my.nextdns.io")
            }
            // This scenario specifically tests borrowing Android DNS and the recovery lease.
            assertTrue(SparkleBridge.setKeepStrict(app, false))
            Blocklist.ensureLoaded(app)
            assertTrue(Blocklist.addCustom(app, domain))
            SparkleBridge.setEnabled(app, true)
            assertTrue(prefs.setTransport(target.value, transport))
            assertEquals(SystemQuickActionResult.SUCCESS, SystemQuickActions.setActiveDns(app, target.value))
            awaitState("VPN failed to become the DNS network") {
                DohVpnService.active.value != null &&
                    cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }
            assertEquals(transport == DnsTransport.DOT, requireNotNull(DohVpnService.active.value).isDot)
            assertEquals(target, gateway.read())
            assertTrue("Fresh resolver probe", DohVpnService.checkSystemRoute())
            assertTrue("Second probe must not reuse a cached response", DohVpnService.checkSystemRoute())
            assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            val vpnNetwork = requireNotNull(cm.activeNetwork)
            val links = requireNotNull(cm.getLinkProperties(vpnNetwork))
            assertEquals(listOf(dns), links.dnsServers)
            assertTrue(links.routes.any { it.destination.address == dns && it.destination.prefixLength == 32 })
            assertTrue(links.routes.any { it.isDefaultRoute && it.destination.address is Inet4Address })
            assertFalse(links.linkAddresses.any { it.address is Inet6Address })
            assertFalse(links.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address &&
                it.type == android.net.RouteInfo.RTN_UNICAST })
            // UDP connect checks source selection without sending a datagram off the emulator.
            DatagramSocket().use {
                it.connect(InetAddress.getByName("192.0.2.1"), 443)
                assertFalse(it.localAddress.isAnyLocalAddress)
                assertEquals("10.111.222.1", it.localAddress.hostAddress)
            }
            QueryLog.enableRecording(true)
            val query = DnsMessage.buildQuery(domain)
            DatagramSocket().use {
                it.connect(dns, 53)
                assertEquals("10.111.222.1", it.localAddress.hostAddress)
                it.soTimeout = 5000
                it.send(DatagramPacket(query, query.size, dns, 53))
                val reply = DatagramPacket(ByteArray(512), 512)
                it.receive(reply)
                assertEquals(dns, reply.address)
                assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(reply.data))
                assertEquals(domain, DnsMessage.question(reply.data)?.name)
            }
            // An arbitrary external resolver address must be intercepted, not contacted.
            val external = InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
            DatagramSocket().use {
                it.soTimeout = 5000
                it.connect(external, 53)
                it.send(DatagramPacket(query, query.size, external, 53))
                val reply = DatagramPacket(ByteArray(512), 512)
                it.receive(reply)
                assertEquals(external, reply.address)
                assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(reply.data))
            }
            java.net.Socket().use { socket ->
                socket.soTimeout = 8000
                socket.connect(java.net.InetSocketAddress(external, 53), 5000)
                val frame = java.io.DataOutputStream(socket.getOutputStream())
                frame.writeShort(query.size)
                frame.write(query)
                frame.flush()
                val input = java.io.DataInputStream(socket.getInputStream())
                val answer = ByteArray(input.readUnsignedShort())
                input.readFully(answer)
                assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(answer))
                assertEquals(domain, DnsMessage.question(answer)?.name)
            }
            for (port in listOf(853, 443)) {
                val connected = runCatching {
                    java.net.Socket().use { it.connect(java.net.InetSocketAddress(external, port), 2000) }
                }.isSuccess
                assertFalse("External encrypted DNS destination unexpectedly connected", connected)
            }
            awaitState("Local block missing from history") {
                QueryLog.snapshot().any { it.domain == domain && it.status == QueryStatus.BLOCKED }
            }
            val sustainedFailure = if (weekly) weeklyProbe(dns, domain, if (transport == DnsTransport.DOH) cm else null) else null
            SparkleBridge.setEnabled(app, false)
            val stopStarted = SystemClock.elapsedRealtime()
            assertTrue(SparkleBridge.stop(app))
            awaitState("VPN still active") { DohVpnService.active.value == null }
            awaitState("Android retained the VPN DNS route after stop") {
                cm.getLinkProperties(vpnNetwork)?.dnsServers?.contains(dns) != true
            }
            awaitState("Normal network did not return after explicit stop") {
                val network = cm.activeNetwork ?: return@awaitState false
                val caps = cm.getNetworkCapabilities(network) ?: return@awaitState false
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    cm.getLinkProperties(network)?.routes?.any {
                        it.isDefaultRoute && it.destination.address is Inet4Address
                    } == true && !DohVpnService.startingOrActive
            }
            assertEquals("hostname", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            assertEquals(target.value, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
            if (weekly) verifyRestoredDns(cm, target.value, "stop", "my.nextdns.io", stopStarted)
            if (weekly && transport == DnsTransport.DOT) {
                // Three additional actual DoT connect/disconnect cycles per emulator.
                // Keep the original performance measurement and packet-capture requirements.
                QueryLog.enableRecording(true)
                repeat(3) { index ->
                    SparkleBridge.setEnabled(app, true)
                    assertEquals(SystemQuickActionResult.SUCCESS, SystemQuickActions.setActiveDns(app, target.value))
                    awaitState("Repeated DoT VPN did not activate") {
                        DohVpnService.active.value?.isDot == true &&
                            cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                    }
                    assertTrue(DohVpnService.checkSystemRoute())
                    assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
                    assertAuditLocalBlock("qt-local-${java.util.UUID.randomUUID()}.$domain")
                    SparkleBridge.setEnabled(app, false)
                    val repeatStarted = SystemClock.elapsedRealtime()
                    assertTrue(SparkleBridge.stop(app))
                    awaitState("Repeated DoT VPN did not release") {
                        !DohVpnService.startingOrActive &&
                            cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
                    }
                    assertEquals("hostname", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
                    assertEquals(target.value, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
                    verifyRestoredDns(cm, target.value, "stop-repeat-${index + 1}", "my.nextdns.io", repeatStarted)
                }
            }
            // Simulate the client disappearing without its stop callback. The other
            // process must restore strict mode on unbind, without the periodic job.
            val token = java.util.UUID.randomUUID().toString()
            RecoveryLease.bind(app, token)
            awaitState("Recovery service did not bind") { RecoveryLease.arm(app, token, target.value) }
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "off"))
            assertFalse(RecoveryLease.recover(app, "stale"))
            assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
            if (weekly) awaitState("Private DNS never disengaged before simulated client loss") {
                cm.getLinkProperties(cm.activeNetwork)?.isPrivateDnsActive == false
            }
            val lossStarted = SystemClock.elapsedRealtime()
            RecoveryLease.release(app, keepLease = true)
            awaitState("Lost VPN client did not restore strict DNS") {
                Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == "hostname"
            }
            assertEquals(target.value, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
            if (weekly) verifyRestoredDns(cm, target.value, "client-loss", "test.nextdns.io", lossStarted)
            sustainedFailure?.let { throw it }
        } finally {
            SparkleBridge.setEnabled(app, false)
            SparkleBridge.stop(app)
            RecoveryLease.release(app)
            SparkleBridge.setKeepStrict(app, oldStrict)
            if (previousTransport == null) prefs.clearTransportChoice(target.value)
            else prefs.setTransport(target.value, previousTransport)
            QueryLog.enableRecording(false)
            Blocklist.removeCustom(app, domain)
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, oldHost)
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, oldMode)
            shell("appops set ${app.packageName} ACTIVATE_VPN default")
        }
    }

    /** Independent emulator control: native strict DNS recovery without ever starting a VPN.
     * This distinguishes native resolver/environment problems from full-tunnel teardown.
     */
    @Test fun emulatorNativeStrictDnsRecoveryWithoutVpn() {
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("nativeControl") == "true")
        val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
        val resolver = app.contentResolver
        val oldMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val oldHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        val target = "abc123.dns.nextdns.io"
        shell("pm grant ${app.packageName} android.permission.WRITE_SECURE_SETTINGS")
        try {
            assertFalse(DohVpnService.startingOrActive)
            assertFalse(cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, target))
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "hostname"))
            captureControl("start")
            verifyRestoredDns(cm, target, "baseline", "my.nextdns.io")
            val token = java.util.UUID.randomUUID().toString()
            RecoveryLease.bind(app, token)
            awaitState("Native control recovery service did not bind") { RecoveryLease.arm(app, token, target) }
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "off"))
            awaitState("Native control Private DNS never disengaged") {
                cm.getLinkProperties(cm.activeNetwork)?.isPrivateDnsActive == false
            }
            // No app DNS lookup may run while strict mode is disabled.
            val lossStarted = SystemClock.elapsedRealtime()
            RecoveryLease.release(app, keepLease = true)
            awaitState("Native control strict DNS not restored") {
                Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == "hostname"
            }
            assertEquals(target, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
            verifyRestoredDns(cm, target, "client-loss", "test.nextdns.io", lossStarted)
            // Exercise the new independent TLS path even on a fast native
            // recovery. Unlike the native query above, this probe never asks
            // Android's resolver and must succeed on the same physical network.
            val physical = requireNotNull(cm.activeNetwork)
            val independent = CompletableFuture<com.rbn.qtsettings.platform.dns.NativeDotProbe.Result>()
            val direct = com.rbn.qtsettings.platform.dns.NativeDotProbe(app, physical, target, {
                cm.activeNetwork == physical &&
                    cm.getNetworkCapabilities(physical)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true &&
                    Settings.Global.getString(resolver, PRIVATE_DNS_MODE) == "hostname" &&
                    Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER) == target
            }, { independent.complete(it) })
            try {
                direct.start()
                assertEquals("Independent authenticated DoT proof on physical network failed",
                    com.rbn.qtsettings.platform.dns.NativeDotProbe.Result.ANSWER,
                    independent.get(4_000L, TimeUnit.MILLISECONDS))
                android.util.Log.i("QtWeekly", "nativeIndependentDot=ok")
            } finally { direct.cancel() }
            captureControl("end")
        } finally {
            RecoveryLease.release(app)
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, oldHost)
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, oldMode)
        }
    }

    private fun captureControl(phase: String) {
        java.net.Socket().use { socket ->
            socket.soTimeout = 5000
            socket.connect(java.net.InetSocketAddress("10.0.2.2", 18987), 5000)
            socket.getOutputStream().write("qt-control-$phase".toByteArray())
            assertEquals(42, socket.getInputStream().read())
        }
    }

    // The Settings write returns before Android finishes revalidating strict Private DNS.
    // Require a fresh answer before the next test phase changes the network again.
    private fun verifyRestoredDns(
        cm: ConnectivityManager, host: String, phase: String, name: String,
        start: Long = SystemClock.elapsedRealtime(),
    ) {
        val deadline = start + 30_000
        awaitState("Strict DNS route missing after $phase") {
            val active = cm.activeNetwork ?: return@awaitState false
            val links = cm.getLinkProperties(active) ?: return@awaitState false
            cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false &&
                links.isPrivateDnsActive && links.privateDnsServerName == host
        }
        val network = requireNotNull(cm.activeNetwork)
        fun routeDiagnostic(event: String) {
            val current = cm.activeNetwork
            val links = cm.getLinkProperties(current)
            val caps = cm.getNetworkCapabilities(current)
            android.util.Log.i("QtWeekly", "strictDns=$phase event=$event elapsedMs=${SystemClock.elapsedRealtime() - start}" +
                " strict=${links?.isPrivateDnsActive == true} sameNetwork=${current == network}" +
                " validated=${caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true}" +
                " dnsServers=${links?.dnsServers?.size ?: 0}")
        }
        routeDiagnostic("routeReady")
        // Private DNS readiness and general Internet validation are distinct.
        // If the latter is delayed, record a real explicitly bound DNS answer
        // before validation (without relaxing the original validation gate).
        // The capture still rejects cleartext queries for this name.
        val earlyCancel = android.os.CancellationSignal()
        val earlyResult = CompletableFuture<Pair<String, Long>>()
        val unvalidated = cm.getNetworkCapabilities(network)
            ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true
        if (unvalidated) {
            val currentLinks = requireNotNull(cm.getLinkProperties(network))
            assertTrue(currentLinks.isPrivateDnsActive)
            assertEquals(host, currentLinks.privateDnsServerName)
            assertEquals("hostname", Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE))
            assertEquals(host, Settings.Global.getString(app.contentResolver, PRIVATE_DNS_SPECIFIER))
            runCatching { DnsResolver.getInstance().query(
                network, name, DnsResolver.TYPE_A,
                DnsResolver.FLAG_NO_CACHE_LOOKUP or DnsResolver.FLAG_NO_CACHE_STORE,
                Executor { it.run() }, earlyCancel, object : DnsResolver.Callback<List<InetAddress>> {
                    override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                        val ok = rcode == 0 && answer.any {
                            it is Inet4Address && !it.isAnyLocalAddress && !it.isLoopbackAddress
                        }
                        earlyResult.complete((if (ok) "ok" else "no-answer") to (SystemClock.elapsedRealtime() - start))
                    }
                    override fun onError(error: DnsResolver.DnsException) {
                        earlyResult.complete("error" to (SystemClock.elapsedRealtime() - start))
                    }
                }
            ) }.onFailure { earlyResult.complete("error" to (SystemClock.elapsedRealtime() - start)) }
        }
        try {
            // The original full validation and uncached A-answer gates remain.
            while (SystemClock.elapsedRealtime() < deadline &&
                cm.getNetworkCapabilities(network)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true) {
                assertEquals("Physical network changed after $phase", network, cm.activeNetwork)
                SystemClock.sleep(200)
            }
        } finally {
            if (unvalidated) {
                val early = earlyResult.getNow(null)
                android.util.Log.i("QtWeekly", "strictDns=$phase earlyDns=${early?.first ?: "pending"} elapsedMs=${early?.second ?: (SystemClock.elapsedRealtime() - start)}")
            }
            earlyCancel.cancel()
        }
        routeDiagnostic("validationReady")
        assertTrue("Physical network never validated strict DNS after $phase",
            cm.getNetworkCapabilities(network)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true)
        fun assertNativeRoute() {
            assertEquals("Physical network changed after $phase", network, cm.activeNetwork)
            val links = requireNotNull(cm.getLinkProperties(network))
            assertTrue("Strict DNS became inactive after $phase", links.isPrivateDnsActive)
            assertEquals(host, links.privateDnsServerName)
            assertFalse(cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != false)
        }
        var attempt = 0
        while (SystemClock.elapsedRealtime() < deadline && attempt < 3) {
            assertNativeRoute()
            attempt++
            routeDiagnostic("attempt$attempt")
            val result = CompletableFuture<Boolean>()
            val cancel = android.os.CancellationSignal()
            DnsResolver.getInstance().query(
                network, name, DnsResolver.TYPE_A,
                DnsResolver.FLAG_NO_CACHE_LOOKUP or DnsResolver.FLAG_NO_CACHE_STORE,
                Executor { it.run() }, cancel, object : DnsResolver.Callback<List<InetAddress>> {
                    override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                        result.complete(rcode == 0 && answer.any {
                            it is Inet4Address && !it.isAnyLocalAddress && !it.isLoopbackAddress
                        })
                    }
                    override fun onError(error: DnsResolver.DnsException) {
                        result.completeExceptionally(error)
                    }
                }
            )
            try {
                val remaining = (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(1)
                val success = result.get(minOf(remaining, 10_000L), TimeUnit.MILLISECONDS)
                assertTrue("No fresh IPv4 answer after $phase", success)
                assertNativeRoute()
                val elapsed = SystemClock.elapsedRealtime() - start
                assertTrue("DNS recovery exceeded 30 seconds after $phase", elapsed <= 30_000)
                android.util.Log.i("QtWeekly", "strictDns=$phase uncachedA=ok elapsedMs=$elapsed attempts=$attempt")
                return
            } catch (e: java.util.concurrent.TimeoutException) {
                routeDiagnostic("timeout$attempt")
            } catch (e: java.util.concurrent.ExecutionException) {
                if (e.cause !is DnsResolver.DnsException) throw e
                val error = e.cause as DnsResolver.DnsException
                routeDiagnostic("resolverError${attempt}Code${error.code}")
            } finally {
                cancel.cancel()
            }
            // Android can temporarily lose validation during native DNS revalidation.
            // A fast resolver error must not consume all three attempts in the first
            // half of the 30s recovery window. Start retries at roughly 10s and 20s,
            // while requiring the same strict route before every fresh query.
            if (attempt < 3) {
                val nextAttemptAt = start + attempt * 10_000L
                val delay = (minOf(nextAttemptAt, deadline) - SystemClock.elapsedRealtime()).coerceAtLeast(0)
                if (delay > 0) SystemClock.sleep(delay)
            }
        }
        routeDiagnostic("failed")
        fail("No uncached strict DNS answer after $phase within 30 seconds (attempts=$attempt)")
    }

    private fun weeklyProbe(dns: InetAddress, domain: String, sustainedNetwork: ConnectivityManager? = null): AssertionError? {
        // Real emulator-to-host traffic proves that IPv4 works and the capture is live.
        java.net.Socket().use { socket ->
            socket.soTimeout = 5000
            socket.connect(java.net.InetSocketAddress("10.0.2.2", 18987), 5000)
            socket.getOutputStream().write("qt-control-start".toByteArray())
            assertEquals(42, socket.getInputStream().read())
        }
        val sustainedFailure = sustainedNetwork?.let { sustainedDohAudit(it, domain) }
        val ipv6 = InetAddress.getByName("2001:db8::17")
        val sent = try {
            DatagramSocket().use {
                val marker = "qt-ipv6-egress".toByteArray()
                it.send(DatagramPacket(marker, marker.size, ipv6, 18987))
            }
            true
        } catch (_: java.io.IOException) { false }
        assertFalse("Unexpected IPv6 send on full VPN", sent)
        QueryLog.clear()
        val label = "qt-local-" + java.util.UUID.randomUUID()
        try {
            InetAddress.getAllByName("$label.$domain")
            fail("Blocked system lookup unexpectedly resolved")
        } catch (_: java.net.UnknownHostException) { }
        awaitState("System resolver did not reach local filter") { QueryLog.snapshot().any { it.domain == "$label.$domain" && it.status == QueryStatus.BLOCKED } }
        // Exercise the non-blocked path too. DoH failure must not trigger cleartext resolution.
        val upstream = "qt-upstream-${java.util.UUID.randomUUID()}.example.org"
        try {
            InetAddress.getAllByName(upstream)
        } catch (_: java.net.UnknownHostException) { }
        awaitState("No upstream attempt recorded") { QueryLog.snapshot().any { it.domain == upstream && it.status == QueryStatus.OK } }
        val provider = requireNotNull(DohVpnService.active.value)
        val client = cc.skysparkle.sparkledns.DohClient(app, provider)
        try {
            val answer = client.query(DnsMessage.buildQuery("my.nextdns.io"))
            assertEquals("NextDNS returned a DNS error", 0, DnsMessage.rcode(answer))
            assertTrue("No IPv4 answer from NextDNS", answer[6].toInt() != 0 || answer[7].toInt() != 0)
        } finally { client.shutdown() }
        shell("dumpsys connectivity > /data/local/tmp/qt-resolver.txt")
        cc.skysparkle.sparkledns.QueryLog.enableRecording(true)
        // Android's system resolver can still be switching its DNS network just
        // after VPN activation, even when direct UDP and upstream DoT work.
        // Require an actual system-resolver IPv4 answer, never substitute the
        // direct UDP result or allow cleartext fallback.
        val systemDeadline = SystemClock.elapsedRealtime() + 15_000L
        var system = runCatching { InetAddress.getAllByName("my.nextdns.io").any { it is Inet4Address } }
        while (system.getOrDefault(false) != true && SystemClock.elapsedRealtime() < systemDeadline) {
            SystemClock.sleep(500)
            system = runCatching { InetAddress.getAllByName("my.nextdns.io").any { it is Inet4Address } }
        }
        shell("dumpsys connectivity >> /data/local/tmp/qt-resolver.txt")
        val events = cc.skysparkle.sparkledns.QueryLog.snapshot().filter { it.domain == "my.nextdns.io" }
            .map { "${it.type}=${it.status} (${it.latencyMs}ms)" }
        cc.skysparkle.sparkledns.QueryLog.enableRecording(false)
        val wire = DatagramSocket().use { socket ->
            socket.soTimeout = 15000
            socket.connect(dns, 53)
            val payload = DnsMessage.buildQuery("my.nextdns.io")
            socket.send(DatagramPacket(payload, payload.size, dns, 53))
            val reply = DatagramPacket(ByteArray(4096), 4096)
            socket.receive(reply)
            "rcode=${DnsMessage.rcode(reply.data)} answers=${reply.data[7]} bytes=${reply.length}"
        }
        android.util.Log.i("QtWeekly", "Resolver=$system events=$events UDP=$wire status=${DohVpnService.status.value}")
        val list = cc.skysparkle.sparkledns.FilterFiles.presets.getValue("HaGeZi DynDNS")
        try {
            assertEquals(1, Blocklist.addLists(app, listOf(list)))
            assertTrue(Blocklist.download(app, list))
            val deadline = SystemClock.elapsedRealtime() + 90000
            while (Blocklist.busy.value != null && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(100)
            assertTrue(Blocklist.error.value.orEmpty(), Blocklist.lists.value.any { it.url == list && it.refreshable })
        } finally { Blocklist.removeList(app, list) }
        assertTrue("Android resolver: ${system.exceptionOrNull()} events=$events UDP=$wire status=${DohVpnService.status.value}",
            system.getOrDefault(false))
        val start = SystemClock.elapsedRealtime()
        val cpu = android.os.Process.getElapsedCpuTime()
        val base = android.os.Debug.getPss()
        var peak = base
        DatagramSocket().use { socket ->
            socket.soTimeout = 5000
            socket.connect(dns, 53)
            repeat(200) { n ->
                val query = DnsMessage.buildQuery("qt-load-$n.$domain", if (n % 2 == 0) 1 else 28)
                socket.send(DatagramPacket(query, query.size, dns, 53))
                val reply = DatagramPacket(ByteArray(512), 512)
                socket.receive(reply)
                assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(reply.data))
                if (n % 20 == 19) peak = maxOf(peak, android.os.Debug.getPss())
            }
        }
        val used = android.os.Process.getElapsedCpuTime() - cpu
        val elapsed = SystemClock.elapsedRealtime() - start
        android.util.Log.i("QtWeekly", "queries=200 cpuMs=$used elapsedMs=$elapsed baseKiB=$base peakKiB=$peak")
        assertTrue("PSS unavailable or exceeded memory guard", base > 0 && peak < 384 * 1024 && peak - base < 96 * 1024)
        assertTrue("CPU budget exceeded", used < 10000)
        if (requireNotNull(DohVpnService.active.value).isDot) {
            // The one-off wire diagnostic above turned recording off. Restore
            // it for the independent-UID and parallel assertions; otherwise
            // a real successful encrypted DNS answer appears to have bypassed.
            QueryLog.enableRecording(true)
            // Three bursts separated by ordinary traffic, over the same
            // real encrypted tunnel and packet capture.
            val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
            val vpnNetwork = requireNotNull(cm.activeNetwork)
            val provider = requireNotNull(DohVpnService.active.value)
            val started = SystemClock.elapsedRealtime()
            repeat(50) { index ->
                val next = started + index * 2_000L
                val delay = next - SystemClock.elapsedRealtime()
                if (delay > 0) SystemClock.sleep(delay)
                auditIndependentUid(listOf(false), provider.name, "DoT")?.let { throw it }
                if (index % 20 == 0) assertConcurrentDotQueries(cm)
                assertEquals("Long-running DoT changed the VPN", vpnNetwork, cm.activeNetwork)
            }
            android.util.Log.i("QtWeekly", "sustainedDot=ok intervals=50 parallelQueries=36 elapsedMs=${SystemClock.elapsedRealtime() - started}")
            QueryLog.enableRecording(false)
        }
        java.net.Socket().use { socket ->
            socket.soTimeout = 5000
            socket.connect(java.net.InetSocketAddress("10.0.2.2", 18987), 5000)
            socket.getOutputStream().write("qt-control-end".toByteArray())
            assertEquals(42, socket.getInputStream().read())
        }
        return sustainedFailure
    }
}
