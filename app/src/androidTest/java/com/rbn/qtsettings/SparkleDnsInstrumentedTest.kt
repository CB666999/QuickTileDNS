package com.rbn.qtsettings

import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.Network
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

    @Test fun retiredHttpsProfilesCannotActivateOrReplaceNativeDns() {
        val prefs = Prefs(app)
        val gateway = AndroidDnsSystemGateway(app)
        val resolver = app.contentResolver
        val oldMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val oldHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        assertFalse(prefs.saveDohProfile(null, "Old", "https://dns.nextdns.io/abc123"))
        assertFalse(prefs.chooseDohProfile("legacy"))
        assertFalse(SparkleBridge.startIndependent(app))
        assertFalse(gateway.apply(DnsTarget.Hostname("https://dns.nextdns.io/abc123", "legacy")))
        assertEquals(oldMode, Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
        assertEquals(oldHost, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
    }

    @Test fun namedDotSwitchPreservesTunnelFilterAndRejectsLegacyTransport() {
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
        val resolver = app.contentResolver
        val oldMode = Settings.Global.getString(resolver, PRIVATE_DNS_MODE)
        val oldHost = Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER)
        val oldEnabled = SparkleBridge.enabled(app)
        val oldStrict = SparkleBridge.keepStrict(app)
        val oldRecording = QueryLog.recording
        val domain = "qt-dot-switch.example.org"
        shell("pm grant ${app.packageName} android.permission.WRITE_SECURE_SETTINGS")
        try {
            shell("appops set ${app.packageName} ACTIVATE_VPN allow")
            assertNull(VpnService.prepare(app))
            assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "off"))
            assertTrue(SparkleBridge.setKeepStrict(app, false))
            SparkleBridge.setEnabled(app, true)
            Blocklist.ensureLoaded(app)
            val filterBefore = Blocklist.enabled.value
            try {
                Blocklist.setEnabled(app, true)
                assertTrue(Blocklist.addCustom(app, domain))
                QueryLog.enableRecording(true)
                assertEquals(SystemQuickActionResult.SUCCESS, kotlinx.coroutines.runBlocking {
                    SystemQuickActions.setActiveDnsTransport(app, "dns.quad9.net", DnsTransport.DOT)
                })
                val route = requireNotNull(cm.activeNetwork)
                assertTrue(requireNotNull(DohVpnService.active.value).isDot)
                assertAuditLocalBlock("one.$domain")
                assertConcurrentDotQueries(cm, 24)
                assertEquals(SystemQuickActionResult.FAILED, kotlinx.coroutines.runBlocking {
                    SystemQuickActions.setActiveDnsTransport(app, "dns.quad9.net", DnsTransport.DOH)
                })
                assertEquals(route, cm.activeNetwork)
                assertEquals(SystemQuickActionResult.SUCCESS, kotlinx.coroutines.runBlocking {
                    SystemQuickActions.setActiveDnsTransport(app, "one.one.one.one", DnsTransport.DOT)
                })
                assertEquals(route, cm.activeNetwork)
                assertEquals("tls://one.one.one.one:853", DohVpnService.active.value?.url)
                assertAuditLocalBlock("two.$domain")
                assertConcurrentDotQueries(cm, 24)
            } finally {
                Blocklist.removeCustom(app, domain)
                Blocklist.setEnabled(app, filterBefore)
            }
        } finally {
            SparkleBridge.stop(app)
            awaitState("VPN cleanup failed") { !DohVpnService.startingOrActive }
            SparkleBridge.setEnabled(app, oldEnabled)
            SparkleBridge.setKeepStrict(app, oldStrict)
            QueryLog.enableRecording(oldRecording)
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, oldHost)
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, oldMode)
        }
    }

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
                    val protocols = listOf(DnsTransport.DOT)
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
                for (transport in listOf(DnsTransport.DOT)) {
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
            val mobileHost = "abc123.dns.nextdns.io"
            SparkleBridge.setEnabled(app, true)
            assertTrue(SparkleBridge.setKeepStrict(app, false))
            Blocklist.ensureLoaded(app)
            assertTrue(Blocklist.addCustom(app, domain))
            Blocklist.setEnabled(app, true)
            QueryLog.enableRecording(true)
            automation.setNetworkTypeDetectionEnabled(true)
            automation.setNetworkDnsTarget(true, "off", null)
            automation.setNetworkDnsTarget(false, "hostname", mobileHost)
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
                awaitState("Mobile DoT did not activate") {
                    DohVpnService.active.value?.url == "tls://$mobileHost:853"
                }
                assertTrue(DohVpnService.checkSystemRoute())
                assertAuditLocalBlock("mobile-$round.$domain")
                val liveVpn = requireNotNull(cm.activeNetwork)
                assertEquals(mobileHost, Settings.Global.getString(resolver, PRIVATE_DNS_SPECIFIER))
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
                awaitState("DoT route not recovered on Wi-Fi") {
                    cm.activeNetwork == liveVpn && DohVpnService.active.value != null &&
                        DohVpnService.checkSystemRoute()
                }
                assertAuditLocalBlock("wifi-live-$round.$domain")
                auditIndependentUid(listOf(false), DohVpnService.active.value?.name)?.let { throw it }
                android.util.Log.i("QtAudit", "handoverRound=${round + 1} liveDot=ok")
                apply(wifi)
                assertNull("Off automation must clear the old selection synchronously", prefs.selectedDohId())
                assertEquals("Off automation must commit mode synchronously", "off",
                    Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
                awaitState("Wi-Fi Off rule did not release VPN") { !DohVpnService.startingOrActive }
                assertEquals("off", Settings.Global.getString(resolver, PRIVATE_DNS_MODE))
                android.util.Log.i("QtAudit", "handoverRound=${round + 1} mobileDotWifiOff=ok")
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
        expectedProvider: String? = null, expectedProtocol: String = "DoT"): AssertionError? {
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
            val observations = QueryLog.snapshot().filter { it.domain == name }.takeLast(4).map {
                "type=${it.type},status=${it.status},rcode=${it.rcode},ms=${it.latencyMs}," +
                    "protocolMatch=${it.protocol.equals(expectedProtocol, true)}," +
                    "providerMatch=${expectedProvider == null || it.resolver == expectedProvider}"
            }
            val receiverError = Regex("error=([A-Za-z0-9_.-]+)").find(result)?.groupValues?.get(1)
            val diagnostic = "independentUid=$independent explicit=$explicit activeVpn=$activeVpn " +
                "reachedTunnel=$reached rcode=${rcode ?: "none"} receiverError=$receiverError observations=$observations"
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
        val dns = InetAddress.getByName("10.111.222.2")
        for (type in listOf(1, 28, 65)) {
            val query = DnsMessage.buildQuery(domain, type)
            DatagramSocket().use { socket ->
                socket.soTimeout = 5000
                socket.connect(dns, 53)
                socket.send(DatagramPacket(query, query.size, dns, 53))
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

    @Test fun compareDotBurstOnEmulator() {
        check(Build.HARDWARE in setOf("ranchu", "goldfish"))
        val requested = InstrumentationRegistry.getArguments().getString("lanes")
        assumeTrue(requested != null)
        val lanes = requireNotNull(requested).toInt()
        cc.skysparkle.sparkledns.DotBurstBenchmark.run(lanes)
    }

    // Diagnostic-only passive listeners: no requestNetwork, no network changes.
    // Log just numeric emulator network IDs, capability booleans and fixed events.
    private fun startCauseTrace(cm: ConnectivityManager): () -> Unit {
        fun event(scope: String, kind: String, net: Network, details: String = "") {
            val id = net.toString().toIntOrNull() ?: return
            android.util.Log.i("QtCause", "scope=$scope event=$kind net=$id$details")
        }
        fun observer(scope: String) = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = event(scope, "available", network)
            override fun onLost(network: Network) = event(scope, "lost", network)
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val bearer = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                    else -> "other"
                }
                event(scope, "capabilities", network,
                    " bearer=$bearer validated=${caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)}" +
                    " internet=${caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)}")
            }
            override fun onLinkPropertiesChanged(network: Network, links: android.net.LinkProperties) =
                event(scope, "link", network, " strict=${links.isPrivateDnsActive && links.privateDnsServerName != null}")
        }
        val physical = observer("physical")
        val default = observer("default")
        val request = android.net.NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
        cm.registerNetworkCallback(request, physical)
        try {
            cm.registerDefaultNetworkCallback(default)
        } catch (e: RuntimeException) {
            cm.unregisterNetworkCallback(physical)
            throw e
        }
        return {
            runCatching { cm.unregisterNetworkCallback(default) }
            runCatching { cm.unregisterNetworkCallback(physical) }
            Unit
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
        val transport = DnsTransport.DOT
        val domain = "local-block.example.org"
        val dns = InetAddress.getByName("10.111.222.2")
        shell("pm grant ${app.packageName} android.permission.WRITE_SECURE_SETTINGS")
        val stopCauseTrace = startCauseTrace(cm)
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
                if (Build.VERSION.SDK_INT >= 37) verifyAndroid37LanAccessWithoutVpn(cm)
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
            assertTrue("Full VPN must route ordinary IPv4", links.routes.any {
                it.isDefaultRoute && it.destination.address is Inet4Address &&
                    it.type == android.net.RouteInfo.RTN_UNICAST })
            assertFalse(links.linkAddresses.any { it.address is Inet6Address })
            assertFalse(links.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address &&
                it.type == android.net.RouteInfo.RTN_UNICAST })
            // UDP connect checks source selection without sending a datagram off the emulator.
            DatagramSocket().use {
                it.connect(InetAddress.getByName("192.0.2.1"), 443)
                assertFalse(it.localAddress.isAnyLocalAddress)
                assertEquals("Ordinary IPv4 must use the TUN route", "10.111.222.1", it.localAddress.hostAddress)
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
            // Direct public DNS must be handled locally, including TCP DNS.
            val external = InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
            val bypassName = "qt-local-${java.util.UUID.randomUUID()}.$domain"
            val bypassQuery = DnsMessage.buildQuery(bypassName)
            for (endpoint in listOf(dns, external, InetAddress.getByName("1.1.1.1"), InetAddress.getByName("192.0.2.53"))) {
                DatagramSocket().use {
                    it.soTimeout = 5000
                    it.connect(endpoint, 53)
                    assertEquals("10.111.222.1", it.localAddress.hostAddress)
                    it.send(DatagramPacket(bypassQuery, bypassQuery.size, endpoint, 53))
                    val reply = DatagramPacket(ByteArray(512), 512)
                    it.receive(reply)
                    assertEquals(endpoint, reply.address)
                    assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(reply.data))
                }
                java.net.Socket().use { socket ->
                    socket.soTimeout = 8000
                    socket.connect(java.net.InetSocketAddress(endpoint, 53), 5000)
                    val frame = java.io.DataOutputStream(socket.getOutputStream())
                    frame.writeShort(bypassQuery.size)
                    frame.write(bypassQuery)
                    frame.flush()
                    val input = java.io.DataInputStream(socket.getInputStream())
                    val answer = ByteArray(input.readUnsignedShort())
                    input.readFully(answer)
                    assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(answer))
                    assertEquals(bypassName, DnsMessage.question(answer)?.name)
                }
            }
            // Non-blocked external DNS must also use the selected encrypted
            // provider, rather than merely returning a local block.
            val allowed = DnsMessage.buildQuery("my.nextdns.io")
            DatagramSocket().use {
                it.soTimeout = 10_000
                it.send(DatagramPacket(allowed, allowed.size, external, 53))
                val reply = DatagramPacket(ByteArray(4096), 4096)
                it.receive(reply)
                assertEquals(external, reply.address)
                assertEquals(0, DnsMessage.rcode(reply.data))
                assertTrue(reply.data[6].toInt() != 0 || reply.data[7].toInt() != 0)
            }
            val chosen = requireNotNull(DohVpnService.active.value)
            awaitState("Direct DNS did not use selected DoT") {
                QueryLog.snapshot().any { it.domain == "my.nextdns.io" &&
                    it.status in listOf(QueryStatus.OK, QueryStatus.CACHED) &&
                    it.resolver == chosen.name && it.protocol == "DoT" }
            }
            for (port in listOf(853, 443)) {
                val connected = runCatching {
                    java.net.Socket().use { it.connect(java.net.InetSocketAddress(external, port), 2000) }
                }.isSuccess
                assertFalse("Google encrypted DNS endpoint connected", connected)
            }
            // A QUIC/DoQ marker must never be visible in the external capture.
            DatagramSocket().use {
                val marker = "qt-dns-bypass".toByteArray()
                it.send(DatagramPacket(marker, marker.size, external, 443))
            }
            val dohName = DnsMessage.buildQuery("dns.google")
            DatagramSocket().use {
                it.soTimeout = 5000
                it.send(DatagramPacket(dohName, dohName.size, dns, 53))
                val reply = DatagramPacket(ByteArray(512), 512)
                it.receive(reply)
                assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(reply.data))
            }
            awaitState("Encrypted DNS hostname block not recorded") {
                QueryLog.snapshot().any { it.domain == "dns.google" && it.status == QueryStatus.BLOCKED }
            }
            android.util.Log.i("QtWeekly", "knownDnsBypass=blocked")
            // Regression for the reported browser stalls: actual TLS/HTTPS
            // through Android while the local filter is enabled, not just DNS.
            val https = java.net.URL("https://my.nextdns.io/").openConnection(java.net.Proxy.NO_PROXY) as javax.net.ssl.HttpsURLConnection
            try {
                https.connectTimeout = 10_000
                https.readTimeout = 10_000
                https.instanceFollowRedirects = false
                android.util.Log.i("QtWeekly", "directHttps=start")
                val response = https.responseCode
                assertTrue("Ordinary HTTPS failed with local filtering: HTTP $response", response in 200..399)
                if (response == 200) https.inputStream.use {
                    assertTrue("HTTPS returned no content", it.read() != -1)
                }
                android.util.Log.i("QtWeekly", "directHttps=ok")
            } finally { https.disconnect() }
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
            stopCauseTrace()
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
     * This distinguishes native resolver/environment problems from DNS-tunnel teardown.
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
        val stopCauseTrace = startCauseTrace(cm)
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
            // Match the three additional stop cycles without a VPN. The
            // original control and capture assertions remain mandatory.
            repeat(3) { index ->
                val cycle = index + 1
                assertFalse(DohVpnService.startingOrActive)
                assertFalse(cm.getNetworkCapabilities(cm.activeNetwork)
                    ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
                android.util.Log.i("QtCause", "control=native-toggle-off cycle=$cycle")
                assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "off"))
                awaitState("Native repeat Private DNS never disengaged") {
                    cm.getLinkProperties(cm.activeNetwork)?.isPrivateDnsActive == false
                }
                SystemClock.sleep(3000)
                val repeatStarted = SystemClock.elapsedRealtime()
                android.util.Log.i("QtCause", "control=native-toggle-restore cycle=$cycle")
                assertTrue(Settings.Global.putString(resolver, PRIVATE_DNS_MODE, "hostname"))
                verifyRestoredDns(cm, target, "native-repeat-$cycle", "my.nextdns.io", repeatStarted)
            }
            // Isolate the settings notification from mode changes and VPN
            // teardown. It does not write settings or relax strict DNS.
            android.util.Log.i("QtCause", "control=notification-only cycle=1")
            resolver.notifyChange(Settings.Global.getUriFor(PRIVATE_DNS_MODE), null, 0)
            verifyRestoredDns(cm, target, "notification-only", "my.nextdns.io")
            SystemClock.sleep(12_000)
            verifyRestoredDns(cm, target, "notification-later", "my.nextdns.io")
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
            stopCauseTrace()
            RecoveryLease.release(app)
            Settings.Global.putString(resolver, PRIVATE_DNS_SPECIFIER, oldHost)
            Settings.Global.putString(resolver, PRIVATE_DNS_MODE, oldMode)
        }
    }

    /** Same local endpoint, same emulator, no VPN: separate OS permission
     * enforcement from the subsequent real TUN forwarding controls. Only
     * the disposable weekly emulator invokes this test-only shell grant. */
    private fun verifyAndroid37LanAccessWithoutVpn(cm: ConnectivityManager) {
        val permission = "android.permission.ACCESS_LOCAL_NETWORK"
        val denied = android.content.pm.PackageManager.PERMISSION_DENIED
        val allowed = android.content.pm.PackageManager.PERMISSION_GRANTED
        assertEquals("Android 37 LAN audit must start without permission", denied, app.checkSelfPermission(permission))
        assertFalse("LAN permission control must use the physical network",
            cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
        val address = java.net.InetSocketAddress("10.0.2.2", 18987)
        java.net.Socket().use { socket ->
            socket.soTimeout = 5000
            val connected = try {
                socket.connect(address, 2500)
                true
            } catch (_: java.io.IOException) { false }
            if (connected) {
                socket.getOutputStream().write("qt-lan-ungranted".toByteArray())
                assertEquals(42, socket.getInputStream().read())
            }
            // An OS exception or an exempt emulator route is visible separately.
            android.util.Log.i("QtWeekly", "lanPermission=denied_${if (connected) "reachable" else "unreachable"}")
        }
        shell("pm grant ${app.packageName} $permission")
        awaitState("Android 37 LAN permission was not granted") {
            app.checkSelfPermission(permission) == allowed
        }
        java.net.Socket().use { socket ->
            socket.soTimeout = 5000
            socket.connect(address, 5000)
            socket.getOutputStream().write("qt-lan-preflight".toByteArray())
            assertEquals(42, socket.getInputStream().read())
        }
        android.util.Log.i("QtWeekly", "lanPermission=granted_direct_ok")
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
        val physicalTransports = listOf(
            NetworkCapabilities.TRANSPORT_CELLULAR, NetworkCapabilities.TRANSPORT_WIFI,
            NetworkCapabilities.TRANSPORT_ETHERNET, NetworkCapabilities.TRANSPORT_BLUETOOTH
        )
        var network: Network? = null
        var interfaceName: String? = null
        var transports: List<Int>? = null

        // Network handles can be replaced by Android during strict DNS recovery.
        // Never accept a cached/late answer from the retired route. The replacement
        // must be the same physical bearer with unchanged strict configuration.
        fun strictRoute(requireValidated: Boolean): Network? {
            assertEquals("Native DNS selection changed after $phase", "hostname",
                Settings.Global.getString(app.contentResolver, PRIVATE_DNS_MODE))
            assertEquals(host, Settings.Global.getString(app.contentResolver, PRIVATE_DNS_SPECIFIER))
            val current = cm.activeNetwork ?: return null
            val caps = cm.getNetworkCapabilities(current) ?: return null
            val links = cm.getLinkProperties(current) ?: return null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return null
            val currentInterface = links.interfaceName ?: return null
            val currentTransports = physicalTransports.filter { caps.hasTransport(it) }
            if (network != null) {
                assertEquals("Physical interface changed after $phase", interfaceName, currentInterface)
                assertEquals("Physical transport changed after $phase", transports, currentTransports)
            }
            if (!links.isPrivateDnsActive || links.privateDnsServerName != host) return null
            if (network == null) {
                interfaceName = currentInterface
                transports = currentTransports
            } else if (network != current) {
                android.util.Log.i("QtWeekly", "strictDns=$phase event=networkRecreated elapsedMs=${SystemClock.elapsedRealtime() - start}")
            }
            network = current
            return if (!requireValidated || caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
                current else null
        }

        fun awaitRoute(requireValidated: Boolean): Network? {
            while (SystemClock.elapsedRealtime() < deadline) {
                strictRoute(requireValidated)?.let { return it }
                SystemClock.sleep(200)
            }
            return null
        }

        fun routeDiagnostic(event: String) {
            val current = cm.activeNetwork
            val links = cm.getLinkProperties(current)
            val caps = cm.getNetworkCapabilities(current)
            android.util.Log.i("QtWeekly", "strictDns=$phase event=$event elapsedMs=${SystemClock.elapsedRealtime() - start}" +
                " strict=${links?.isPrivateDnsActive == true} sameNetwork=${current == network}" +
                " validated=${caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true}" +
                " dnsServers=${links?.dnsServers?.size ?: 0}")
        }
        val initial = awaitRoute(false)
        assertNotNull("Strict DNS route missing after $phase", initial)
        routeDiagnostic("routeReady")
        // Record an early explicitly bound DNS result if Android has not yet
        // validated Internet connectivity; this is diagnostic only.
        val earlyCancel = android.os.CancellationSignal()
        val earlyResult = CompletableFuture<Pair<String, Long>>()
        val unvalidated = cm.getNetworkCapabilities(initial)
            ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true
        if (unvalidated) {
            runCatching { DnsResolver.getInstance().query(
                requireNotNull(initial), name, DnsResolver.TYPE_A,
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
            assertNotNull("Physical network never validated strict DNS after $phase", awaitRoute(true))
        } finally {
            if (unvalidated) {
                val early = earlyResult.getNow(null)
                val status = if (cm.activeNetwork != initial) "retired-route" else early?.first ?: "pending"
                android.util.Log.i("QtWeekly", "strictDns=$phase earlyDns=$status elapsedMs=${early?.second ?: (SystemClock.elapsedRealtime() - start)}")
            }
            earlyCancel.cancel()
        }
        routeDiagnostic("validationReady")

        var attempt = 0
        while (SystemClock.elapsedRealtime() < deadline && attempt < 3) {
            val bound = awaitRoute(true) ?: break
            attempt++
            routeDiagnostic("attempt$attempt")
            val result = CompletableFuture<Boolean>()
            val cancel = android.os.CancellationSignal()
            try {
                DnsResolver.getInstance().query(
                    bound, name, DnsResolver.TYPE_A,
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
                val queryDeadline = minOf(deadline, SystemClock.elapsedRealtime() + 10_000L)
                // Do not wait out a retired handle's resolver timeout.
                while (!result.isDone && cm.activeNetwork == bound &&
                    SystemClock.elapsedRealtime() < queryDeadline) SystemClock.sleep(100)
                if (cm.activeNetwork != bound) {
                    routeDiagnostic("retiredAttempt$attempt")
                } else if (!result.isDone) {
                    routeDiagnostic("timeout$attempt")
                } else {
                    val success = result.get()
                    val current = strictRoute(true)
                    if (current == bound && cm.activeNetwork == bound) {
                        assertTrue("No fresh IPv4 answer after $phase", success)
                        val elapsed = SystemClock.elapsedRealtime() - start
                        assertTrue("DNS recovery exceeded 30 seconds after $phase", elapsed <= 30_000)
                        android.util.Log.i("QtWeekly", "strictDns=$phase uncachedA=ok elapsedMs=$elapsed attempts=$attempt")
                        return
                    }
                    routeDiagnostic("discardedAttempt$attempt")
                }
            } catch (e: java.util.concurrent.ExecutionException) {
                if (e.cause !is DnsResolver.DnsException) throw e
                val error = e.cause as DnsResolver.DnsException
                routeDiagnostic("resolverError${attempt}Code${error.code}")
            } catch (e: RuntimeException) {
                if (cm.activeNetwork == bound) throw e
                routeDiagnostic("retiredAttempt$attempt")
            } finally {
                cancel.cancel()
            }
            // Preserve the same three attempts and 30-second recovery window.
            // Retry immediately on an actual replacement; otherwise space
            // attempts to avoid exhausting the budget on fast transient errors.
            if (attempt < 3) {
                val nextAttemptAt = minOf(start + attempt * 10_000L, deadline)
                while (SystemClock.elapsedRealtime() < nextAttemptAt && cm.activeNetwork == bound)
                    SystemClock.sleep(100)
            }
        }
        routeDiagnostic("failed")
        fail("No uncached strict DNS answer after $phase within 30 seconds (attempts=$attempt)")
    }

    /** Reproduce the 164-query mobile leak-test burst, including distinct
     * uncached questions and retransmissions. Every reply must reach its own
     * original transaction ID without SERVFAIL or a replacement VPN. */
    private fun assertMeasuredDotBurst(dns: InetAddress) {
        val count = 164
        val nonce = java.util.UUID.randomUUID().toString()
        val started = SystemClock.elapsedRealtime()
        DatagramSocket().use { socket ->
            socket.receiveBufferSize = 512 * 1024
            socket.soTimeout = 8_000
            socket.connect(dns, 53)
            val remaining = (0 until count).toMutableSet()
            val expected = HashMap<Int, DnsMessage.Question>()
            repeat(count) { index ->
                val label = if (index % 4 == 0) "shared" else index.toString()
                val packet = DnsMessage.buildQuery("qt-upstream-burst-$label-$nonce.example.org")
                packet[0] = (index ushr 8).toByte()
                packet[1] = index.toByte()
                expected[index] = requireNotNull(DnsMessage.question(packet))
                socket.send(DatagramPacket(packet, packet.size))
            }
            while (remaining.isNotEmpty()) {
                val left = (8_000L - (SystemClock.elapsedRealtime() - started)).coerceAtLeast(1L)
                socket.soTimeout = left.toInt()
                val reply = DatagramPacket(ByteArray(4096), 4096)
                socket.receive(reply)
                assertTrue("Short burst reply", reply.length >= 12)
                val bytes = reply.data.copyOf(reply.length)
                val id = ((bytes[0].toInt() and 255) shl 8) or (bytes[1].toInt() and 255)
                assertTrue("Unexpected or duplicate burst reply ID $id", remaining.remove(id))
                assertEquals(expected[id], DnsMessage.question(bytes))
                assertTrue("DoT burst failed ID $id rcode=${DnsMessage.rcode(bytes)}",
                    DnsMessage.rcode(bytes) in listOf(0, 3))
            }
        }
        android.util.Log.i("QtWeekly", "measuredDotBurst=ok queries=$count elapsedMs=${SystemClock.elapsedRealtime() - started}")
    }

    private fun weeklyProbe(dns: InetAddress, domain: String, sustainedNetwork: ConnectivityManager? = null): AssertionError? {
        // Real emulator-to-host traffic proves that IPv4 works and the capture is live.
        java.net.Socket().use { socket ->
            socket.soTimeout = 5000
            socket.connect(java.net.InetSocketAddress("10.0.2.2", 18987), 5000)
            socket.getOutputStream().write("qt-control-start".toByteArray())
            assertEquals(42, socket.getInputStream().read())
        }
        if (Build.VERSION.SDK_INT >= 37) {
            assertEquals(android.content.pm.PackageManager.PERMISSION_GRANTED,
                app.checkSelfPermission("android.permission.ACCESS_LOCAL_NETWORK"))
            android.util.Log.i("QtWeekly", "lanPermission=granted_vpn_ok")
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
        assertFalse("Unexpected IPv6 send on full IPv4 VPN", sent)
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
            assertMeasuredDotBurst(dns)
            // Three bursts separated by ordinary traffic, over the same
            // real encrypted tunnel and packet capture.
            val cm = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
            val vpnNetwork = requireNotNull(cm.activeNetwork)
            val provider = requireNotNull(DohVpnService.active.value)
            val started = SystemClock.elapsedRealtime()
            // The reported leak appeared late. Sample for at least 120 seconds
            // in both the short PR check and full test.
            val intervals = 61
            val stride = 21
            repeat(intervals) { index ->
                val next = started + index * 2_000L
                val delay = next - SystemClock.elapsedRealtime()
                if (delay > 0) SystemClock.sleep(delay)
                auditIndependentUid(listOf(false), provider.name, "DoT")?.let { throw it }
                if (index % stride == 0) {
                    assertConcurrentDotQueries(cm)
                    val name = "qt-local-${java.util.UUID.randomUUID()}.$domain"
                    val query = DnsMessage.buildQuery(name)
                    val publicDns = InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))
                    DatagramSocket().use { socket ->
                        socket.soTimeout = 5000
                        socket.send(DatagramPacket(query, query.size, publicDns, 53))
                        val response = DatagramPacket(ByteArray(512), 512)
                        socket.receive(response)
                        assertEquals(DnsMessage.RCODE_NXDOMAIN, DnsMessage.rcode(response.data))
                        assertEquals(publicDns, response.address)
                    }
                }
                assertEquals("Long-running DoT changed the VPN", vpnNetwork, cm.activeNetwork)
            }
            android.util.Log.i("QtWeekly", "sustainedDot=ok intervals=$intervals parallelQueries=36 elapsedMs=${SystemClock.elapsedRealtime() - started}")
            QueryLog.enableRecording(false)
        }
        java.net.Socket().use { socket ->
            socket.soTimeout = 5000
            socket.connect(java.net.InetSocketAddress("10.0.2.2", 18987), 5000)
            socket.getOutputStream().write("qt-control-end".toByteArray())
            val input = java.io.DataInputStream(socket.getInputStream())
            assertEquals(42, input.read())
            val stream = ByteArray(128 * 1024)
            val started = SystemClock.elapsedRealtime()
            input.readFully(stream)
            assertTrue("TCP stream data was truncated, duplicated or reordered",
                stream.indices.all { stream[it] == (it and 255).toByte() })
            android.util.Log.i("QtWeekly", "tcpStream=ok bytes=${stream.size} elapsedMs=${SystemClock.elapsedRealtime() - started}")
        }
        return sustainedFailure
    }
}
