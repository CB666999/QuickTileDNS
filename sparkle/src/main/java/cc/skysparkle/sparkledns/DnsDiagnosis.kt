package cc.skysparkle.sparkledns

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.SystemClock
import android.util.AtomicFile
import java.io.File
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

// Match only label boundaries and report a fixed category, not an actual host.
internal fun diagnosisServiceGroup(name: String): String? {
    val host = name.lowercase(java.util.Locale.ROOT).trimEnd('.')
    fun within(domain: String) = host == domain || host.endsWith(".$domain")
    return when {
        within("chatgpt.com") -> "CHATGPT"
        within("openai.com") -> "OPENAI"
        within("oaistatic.com") -> "STATIC"
        within("oaiusercontent.com") -> "CONTENT"
        within("challenges.cloudflare.com") -> "CHALLENGE"
        else -> null
    }
}

internal fun diagnosisFailureGroup(name: String): String {
    val host = name.lowercase(java.util.Locale.ROOT).trimEnd('.')
    fun within(domain: String) = host == domain || host.endsWith(".$domain")
    return diagnosisServiceGroup(name) ?: when {
        within("dnsleaktest.org") || within("dnsleaktest.com") -> "LEAK_TEST"
        within("dnscheck.tools") -> "DNSCHECK_TEST"
        within("nextdns.io") -> "NEXTDNS"
        else -> "OTHER"
    }
}

internal fun diagnosisFailureType(type: Int): String = when (type) {
    1 -> "A"; 28 -> "AAAA"; 64 -> "SVCB"; 65 -> "HTTPS"
    2 -> "NS"; 16 -> "TXT"; 43 -> "DS"; 48 -> "DNSKEY"; else -> "OTHER"
}

// Public service endpoints only; arbitrary per-user/file subdomains stay redacted.
internal fun diagnosticBlockedHost(name: String): String? {
    val group = diagnosisServiceGroup(name) ?: return null
    val host = name.lowercase(java.util.Locale.ROOT).trimEnd('.')
    return if (host in setOf("chatgpt.com", "www.chatgpt.com", "ws.chatgpt.com",
            "codex-cloud-backend.chatgpt.com", "openai.com", "api.openai.com", "auth.openai.com",
            "files.openai.com", "cdn.platform.openai.com", "platform.openai.com",
            "oaistatic.com", "cdn.oaistatic.com", "oaiusercontent.com", "challenges.cloudflare.com"))
        host else "$group-SUBDOMAIN"
}
internal fun diagnosticFilterLabel(label: String): String =
    if (label.length in 1..96 && label.all { it.isLetterOrDigit() || it in " _-+()." } &&
        !label.contains("://") && !label.contains('@')) label else "FILTER_TITLE_REDACTED"

/** Explicit opt-in; no callbacks, timers, probes or disk writes while inactive. */
object DnsDiagnosis {
    enum class NativeEvent { REVALIDATION_BEGIN, NATIVE_ANSWER, NATIVE_UNAVAILABLE, DIRECT_TLS_ANSWER,
        DIRECT_TLS_UNAVAILABLE, REVALIDATION_READY, REVALIDATION_TIMEOUT, REVALIDATION_CANCELLED, RESTORE_OK, RESTORE_FAILED }
    data class View(val running: Boolean = false, val report: String? = null, val storageError: Boolean = false)
    private val state = MutableStateFlow(View())
    val view = state.asStateFlow()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var session: DiagnosisLedger? = null
    private var job: Job? = null
    private var initialized = false
    private val durations = setOf(15, 30, 60, 480, 1440)
    private fun now() = SystemClock.elapsedRealtime()
    private fun file(context: Context) = AtomicFile(File(context.filesDir, "dns-diagnosis.json"))

    @Synchronized fun load(context: Context) {
        if (initialized) return
        initialized = true
        val stored = file(context)
        if (!stored.baseFile.exists()) return
        try {
            val report = JSONObject(String(stored.readFully(), Charsets.UTF_8))
            if (report.optString("state") == "running") {
                report.put("state", "process_interrupted")
                report.put("complete", false)
                save(context, report.toString(2), false)
            } else state.value = View(report = report.toString(2))
        } catch (_: Exception) { state.value = View(storageError = true) }
    }

    // Filled from the installed package; the report header must name the real build.
    @Volatile private var appVersion = "unbekannt"

    @Synchronized fun start(context: Context, minutes: Int) {
        runCatching { context.packageManager.getPackageInfo(context.packageName, 0).versionName }
            .getOrNull()?.let { appVersion = it }
        require(minutes in durations)
        val app = context.applicationContext
        load(app)
        if (session != null) return
        val ledger = DiagnosisLedger(now(), minutes * 60_000L, System.currentTimeMillis())
        session = ledger
        val model = Build.VERSION.SDK_INT
        ledger.event(now(), "started", "android-api-$model")
        save(app, json(ledger, ledger.snapshot(now()), "running"), true)
        job = scope.launch {
            var nextProbe = now()
            var lastSave = now()
            try {
                while (isActive && session === ledger) {
                    val time = now()
                    if (time - ledger.startedAt >= ledger.durationMs) {
                        finish(app, ledger, "completed")
                        break
                    }
                    val environment = withContext(Dispatchers.Main.immediate) { environment(app) }
                    val battery = app.getSystemService(BatteryManager::class.java)
                        ?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)?.takeIf { it in 0..100 }
                    ledger.sample(now(), environment, battery)
                    if (time >= nextProbe) {
                        nextProbe = time + 60_000L
                        val since = now()
                        val result = DohVpnService.diagnosisProbe()
                        if (session === ledger) ledger.probe(now(), result?.first ?: "VPN", result?.second ?: "SKIPPED", now() - since)
                    }
                    publish(app, ledger, now() - lastSave >= 30_000L)
                    if (now() - lastSave >= 30_000L) lastSave = now()
                    delay(5_000)
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { finish(app, ledger, "monitor_error") }
        }
    }

    @Synchronized fun stop(context: Context) {
        session?.let { finish(context.applicationContext, it, "stopped") }
        job?.cancel()
        job = null
    }

    @Synchronized fun clear(context: Context) {
        if (session != null) return
        file(context).delete()
        state.value = View()
    }

    @Synchronized private fun publish(context: Context, ledger: DiagnosisLedger, checkpoint: Boolean) {
        if (session !== ledger) return
        val report = json(ledger, ledger.snapshot(now()), "running")
        if (checkpoint) save(context, report, true)
        else state.value = state.value.copy(running = true, report = report)
    }

    @Synchronized private fun finish(context: Context, ledger: DiagnosisLedger, reason: String) {
        if (session !== ledger) return
        session = null
        save(context, json(ledger, ledger.finish(now(), reason), reason), false)
    }

    private fun save(context: Context, report: String, running: Boolean) {
        val target = file(context)
        val success = runCatching {
            val stream = target.startWrite()
            try { stream.write(report.toByteArray(Charsets.UTF_8)); target.finishWrite(stream) }
            catch (e: Exception) { target.failWrite(stream); throw e }
        }.isSuccess
        state.value = View(running, report, !success)
    }

    // Hooks are independent from QueryLog's optional domain history.
    internal fun query(protocol: String, status: QueryStatus, latency: Int,
        question: DnsMessage.Question? = null, rcode: Int? = null,
        failureSource: String? = null, authenticatedResponse: ByteArray? = null) {
        session?.let {
            val time = now()
            val edeReport = if (status == QueryStatus.FAILED &&
                failureSource in setOf("UPSTREAM", "CACHE", "COALESCED") &&
                authenticatedResponse != null && DnsMessage.isResponse(authenticatedResponse) &&
                DnsMessage.rcode(authenticatedResponse) == DnsMessage.RCODE_SERVFAIL)
                servfailEdeReport(authenticatedResponse) else null
            val replyCause = edeReport?.let { report -> servfailCause(question?.name.orEmpty(), report) }
            it.query(time, protocol, status, latency, failureSource, replyCause, edeReport,
                question?.let { q -> diagnosisFailureGroup(q.name) == "LEAK_TEST" } == true)
            // Opt-in diagnostic only. Store fixed service labels, never the
            // actual full host, browsing history, profile or user identifier.
            if (status == QueryStatus.FAILED && question != null) {
                val result = rcode?.takeIf { code -> code in 0..15 }?.toString() ?: "NONE"
                it.detail(time, protocol, "failed-dns-question",
                    "${diagnosisFailureGroup(question.name)}:${diagnosisFailureType(question.type)}:RCODE$result", latency.toLong())
            }
            val group = question?.let { q -> diagnosisServiceGroup(q.name) }
            if (group != null && question != null) {
                val type = when (question.type) {
                    1 -> "A"; 28 -> "AAAA"; 64 -> "SVCB"; 65 -> "HTTPS"; else -> "OTHER"
                }
                val result = rcode?.takeIf { code -> code in 0..15 }?.toString() ?: "NONE"
                it.detail(time, protocol, "chatgpt-dns", "$group:$type:${status.name}:RCODE$result", latency.toLong())
            }
        }
    }
    /** VPN lifecycle note from the app module, limited to known stages. */
    fun vpnNote(stage: String) {
        if (stage in setOf("recovery-helper-lost", "recovery-helper-back", "recovery-helper-timeout",
                "native-refused-lockdown")) route(stage)
    }

    internal fun route(stage: String, protocol: String = "", duration: Long? = null) {
        session?.let {
            val time = now()
            it.event(time, "vpn", "$stage:$protocol", duration)
            if (stage in setOf("tun-closed", "resolver-swapped-in-place", "reader-failed"))
                it.endObservation(time, stage)
        }
    }
    internal fun wantsBlockedService(question: DnsMessage.Question): Boolean =
        session != null && diagnosisServiceGroup(question.name) != null

    /** Restrict exported detail to ChatGPT/OpenAI service groups and public
     * known hosts. Dynamic subdomains may encode user/file identifiers.
     * Filter display titles are retained only when they are plain labels. */
    internal fun blockedService(protocol: String, question: DnsMessage.Question, sources: List<String>) {
        val active = session ?: return
        val host = diagnosticBlockedHost(question.name) ?: return
        for (source in sources.distinct().take(32)) {
            active.blockedService(now(), protocol,
                "$host:${diagnosisFailureType(question.type)}:${diagnosticFilterLabel(source)}")
        }
    }

    internal fun detail(protocol: String, kind: String, code: String, duration: Long? = null) {
        session?.let { it.detail(now(), protocol, kind, code, duration) }
    }
    internal fun health(protocol: String, reason: String?) {
        session?.let { it.health(now(), protocol, reason) }
    }
    fun native(event: NativeEvent, duration: Long? = null) {
        session?.let { it.event(now(), "native", event.name, duration) }
    }

    private fun environment(context: Context): String {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val network = cm?.activeNetwork
        val caps = network?.let { cm?.getNetworkCapabilities(it) }
        val link = when {
            caps == null -> "none"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "wifi+mobile"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        val provider = DohVpnService.active.value
        val vpn = when {
            provider != null -> "confirmed-${provider.protocolName}"
            DohVpnService.startingOrActive -> "unconfirmed"
            else -> "inactive"
        }
        val valid = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val privateDns = network?.let { cm?.getLinkProperties(it)?.isPrivateDnsActive } == true
        val lanAccess = when {
            Build.VERSION.SDK_INT < 37 -> "legacy"
            context.checkSelfPermission("android.permission.ACCESS_LOCAL_NETWORK") ==
                android.content.pm.PackageManager.PERMISSION_GRANTED -> "granted"
            else -> "denied"
        }
        return "network=$link;validated=$valid;vpn=$vpn;privateDns=$privateDns;filterReady=${Blocklist.ready.value};filterDamaged=${Blocklist.damaged.value};lanAccess=$lanAccess"
    }

    private fun counts(c: DiagnosisLedger.Counts) = JSONObject()
        .put("total", c.total).put("upstream_ok", c.ok).put("cached", c.cached)
        .put("locally_blocked", c.blocked).put("failed", c.failed)
        .put("failed_dnssec_test", c.dnssecTest).put("failed_other", c.otherFailed)
        .put("failed_leak_test_servfail", c.leakTestServfail)
        .put("failed_other_servfail", c.otherServfail).put("failed_local", c.localFailed)
        .put("failed_resolver", c.resolverFailed).put("failed_unclassified", c.unclassifiedFailed)
        .put("transport_attempts_failed", c.transportAttemptsFailed)
        .put("bootstrap_attempts_failed", c.bootstrapAttemptsFailed)
        .put("bootstrap_recoveries", c.bootstrapRecoveries)
        .put("transport_recoveries", c.transportRecoveries)
        .put("mean_resolver_ms", c.average).put("max_resolver_ms", c.latencyMax)

    private fun json(ledger: DiagnosisLedger, data: DiagnosisLedger.Snapshot, status: String): String {
        val events = JSONArray()
        data.events.forEach {
            events.put(JSONObject().put("offset_ms", it.offsetMs).put("kind", it.kind)
                .put("detail", it.detail).put("duration_ms", it.durationMs ?: JSONObject.NULL))
        }
        return JSONObject().put("schema", 2).put("app_version", appVersion)
            .put("state", status).put("complete", status == "completed")
            .put("started_epoch_ms", ledger.wallStart).put("planned_ms", ledger.durationMs).put("elapsed_ms", data.elapsed)
            .put("dot", counts(data.dot)).put("doh", counts(data.doh))
            .put("encrypted_probes_ok", data.probeOk).put("encrypted_probes_failed", data.probeFailed)
            .put("encrypted_probes_skipped", data.probeSkipped)
            .put("longest_observed_resolver_failure_ms", data.longestFailure).put("resolver_failure_open", data.failureOpen)
            .put("battery_start_percent", data.firstBattery ?: JSONObject.NULL).put("battery_last_percent", data.lastBattery ?: JSONObject.NULL)
            .put("environment_samples", data.samples).put("max_sample_gap_ms", data.maxSampleGap)
            .put("events_dropped", data.dropped).put("details", JSONObject(data.details))
            .put("servfail_replies", JSONObject(data.servfailReplies))
            .put("servfail_ede_status", JSONObject(data.servfailEdeStatus))
            .put("servfail_ede_codes", JSONObject(data.servfailEdeCodes))
            .put("chatgpt_block_sources", JSONObject(data.blockedServiceSources)).put("events", events)
            .put("bootstrap_endpoint_legend", "QUAD9_1=9.9.9.9; QUAD9_2=149.112.112.112; UNKNOWN=no selected endpoint. DEADLINE_CANCELLED means the local deadline callback retired the active lease; it does not prove why the peer was slow.")
            .put("limitations", "VPN resolver observations, not independent leak/IPv6 proof. Native DNS measured only during existing revalidation. Probe tests encrypted upstream, not complete Android DNS path. Android may suspend monitoring. Battery is whole-device charge. Resolver timing includes local queue wait; details distinguish local errors and transport phases. Failed counts include actual negative SERVFAIL replies, including intentional DNSSEC tests; servfail_replies separates upstream, cached and coalesced replies by test intent and reported EDE reason. No EDE means the precise cause is unknown. servfail_ede_status distinguishes missing OPT, OPT without EDE, malformed and truncated replies. servfail_ede_codes counts each distinct reported numeric code per response and source, not additional DNS failures; unknown/private codes are bounded. EDE is the provider's report, not independent proof, and provider extra text is omitted for privacy. ChatGPT block-source details are opt-in, limited to public known hostnames (other subdomains grouped) and plain filter display labels; use local query history for exact dynamic hosts. The raw failed count is preserved: failed = failed_dnssec_test + failed_other. The latter includes other SERVFAIL, local, resolver and unclassified failures. Failed leak-test SERVFAIL is a subset of other SERVFAIL; the test domain alone does not establish policy or a harmless error. Identical test-page events beyond 100 are counted in details but not listed. Transport and bootstrap attempt failures are independent observations (a retry may have succeeded), not additional failed queries. Transport recoveries count validated replies within the deadline, including authenticated negative DNS replies; DNS outcome counters remain independent.").toString(2)
    }

    /** TXT export is a readable summary followed by the same chronological evidence as JSON. */
    fun asText(report: String): String {
        val r = JSONObject(report)
        val entries = r.optJSONArray("events")
        val events = (0 until (entries?.length() ?: 0)).map { i ->
            val e = entries!!.getJSONObject(i)
            DiagnosisLine(e.optLong("offset_ms"), e.optString("kind"), e.optString("detail"),
                if (e.isNull("duration_ms")) null else e.optLong("duration_ms"))
        }
        val byClass = events.groupBy { diagnosisEventClass(it.kind, it.detail) }
        val real = byClass[DiagnosisEventClass.REAL].orEmpty()
        val bridged = byClass[DiagnosisEventClass.BRIDGED].orEmpty()
        val tests = byClass[DiagnosisEventClass.TEST].orEmpty()
        val c = r.optJSONObject("dot")
        fun min(ms: Long) = "%d:%02d".format(ms / 60_000, (ms / 1000) % 60)
        return buildString {
            appendLine("QuickTileDNS ${r.optString("app_version", "2.6")} – Diagnose")
            appendLine("Dauer: ${min(r.optLong("elapsed_ms"))} min · Anfragen: ${c?.optLong("total") ?: 0} · " +
                "Akku: ${r.opt("battery_start_percent")} % → ${r.opt("battery_last_percent")} %")
            appendLine()
            val failedQuestions = real.count { it.kind == "failed-dns-question" }
            appendLine("ECHTE FEHLER FÜR APPS: $failedQuestions fehlgeschlagene Anfragen, " +
                "${real.size - failedQuestions} Verbindungs-/VPN-Ereignisse")
            if (real.isEmpty()) appendLine("  keine")
            for (line in real.take(200)) appendLine("  ${min(line.offsetMs)}  ${diagnosisLabel(line)}")
            if (real.size > 200) appendLine("  … ${real.size - 200} weitere (siehe Technische Details)")
            appendLine()
            appendLine("ÜBERBRÜCKT (Apps bekamen trotzdem eine Antwort): ${bridged.size}")
            bridged.groupingBy { diagnosisLabel(it) }.eachCount().forEach { (label, n) -> appendLine("  $n× $label") }
            appendLine()
            appendLine("IM HINTERGRUND ERFASST (keine Fehler für Apps):")
            appendLine("  Testseiten (DNS-Leak-/DNSSEC-Test): ${tests.count { it.kind == "failed-dns-question" }} Ablehnungen")
            appendLine("  Interne Verbindungswiederholungen: DoT ${c?.optLong("transport_attempts_failed") ?: 0}, " +
                "Bootstrap ${c?.optLong("bootstrap_attempts_failed") ?: 0}")
            val paused = events.count { it.kind == "ipv4-tcp" &&
                diagnosisEventClass(it.kind, it.detail) == DiagnosisEventClass.ROUTINE }
            appendLine("  Ungenutzte/pausierte Verbindungen aufgeräumt: $paused")
            val warm = events.filter { it.kind == "warm-up" }
            if (warm.isNotEmpty()) appendLine("  Verbindungen im Hintergrund aufgebaut (langsames Netz): " +
                "${warm.count { it.detail.endsWith("_OK") }} von ${warm.size}")
            val intended = events.filter { it.kind == "vpn" && it.detail.startsWith("stop-requested:") &&
                diagnosisEventClass(it.kind, it.detail) == DiagnosisEventClass.ROUTINE }
            if (intended.isNotEmpty()) appendLine("  Gewollt beendet (z. B. WLAN-Wechsel): " +
                intended.joinToString { it.detail.substringAfter(':').substringBefore(':') })
            appendLine("  Längster Ausfall des DNS-Anbieters: ${r.optLong("longest_observed_resolver_failure_ms") / 1000} s")
            appendLine("  Selbsttests: ${r.opt("encrypted_probes_ok")} ok, ${r.opt("encrypted_probes_failed")} fehlgeschlagen, " +
                "${r.opt("encrypted_probes_skipped")} übersprungen")
            appendLine()
            appendLine("TECHNISCHE DETAILS (für die Auswertung):")
            for (key in listOf("state", "planned_ms", "elapsed_ms", "dot", "doh", "encrypted_probes_ok",
                "encrypted_probes_failed", "encrypted_probes_skipped", "longest_observed_resolver_failure_ms",
                "resolver_failure_open", "battery_start_percent", "battery_last_percent", "environment_samples",
                "max_sample_gap_ms", "events_dropped", "details", "servfail_replies", "servfail_ede_status", "servfail_ede_codes", "chatgpt_block_sources", "bootstrap_endpoint_legend", "limitations")) appendLine("$key: ${r.opt(key)}")
            appendLine("Ereignisse ohne Testseiten (Millisekunden seit Testbeginn):")
            for (e in events) {
                if (diagnosisEventClass(e.kind, e.detail) == DiagnosisEventClass.TEST) continue
                appendLine("${e.offsetMs}  ${e.kind}  ${e.detail}  ${e.durationMs}")
            }
        }
    }
}

internal data class DiagnosisLine(val offsetMs: Long, val kind: String, val detail: String, val durationMs: Long?)

internal enum class DiagnosisEventClass { REAL, BRIDGED, TEST, ROUTINE }

private val TEST_GROUPS = listOf(":LEAK_TEST:", ":DNSCHECK_TEST:")
private val INTENDED_STOPS = listOf("NATIVE_DNS_SELECTED", "PROVIDER_SWITCH", "FILTER_SWITCH", "DNS_SWITCH", "NOTIFICATION")
private val PAUSED_FLOW_CODES = listOf(":FLOW_IDLE", ":DOWNLOAD_ZERO_WINDOW")

/**
 * REAL: an app got no answer, or the tunnel itself changed. BRIDGED: a DoT
 * problem that apps did not notice. TEST: leak/DNSSEC test pages, counted
 * only in the background. Everything else is routine and kept for analysis.
 */
internal fun diagnosisEventClass(kind: String, detail: String): DiagnosisEventClass {
    val tagged = ":$detail:"
    val testDomain = TEST_GROUPS.any { it in tagged }
    return when {
        kind == "failed-dns-question" -> if (testDomain) DiagnosisEventClass.TEST else DiagnosisEventClass.REAL
        kind == "edns-request" && "DIAGNOSTIC_OPT_ADDED" in detail -> DiagnosisEventClass.TEST
        kind == "upstream-dns" && "SERVER_FAILURE" in detail -> DiagnosisEventClass.TEST
        // Stops the user or the user's automation asked for (Wi-Fi handover to
        // native DNS, switching provider or filter, the notification button).
        kind == "vpn" && detail.startsWith("stop-requested:") &&
            detail.removePrefix("stop-requested:").substringBefore(':') in INTENDED_STOPS -> DiagnosisEventClass.ROUTINE
        kind == "vpn" && listOf("stop-requested", "revoked", "reader-failed", "always-on-refused",
            "recovery-helper-timeout", "native-refused-lockdown").any { detail.startsWith(it) } -> DiagnosisEventClass.REAL
        // An app that left a connection unused or stopped reading for the
        // whole idle period: normal cleanup, not a tunnel error.
        kind == "ipv4-tcp" && PAUSED_FLOW_CODES.any { detail.endsWith(it) } -> DiagnosisEventClass.ROUTINE
        kind in setOf("ipv4-tcp", "ipv4-udp") -> DiagnosisEventClass.REAL
        kind == "stale-answer" || kind == "transport-recovery" -> DiagnosisEventClass.BRIDGED
        kind == "doh-fallback" && (detail.endsWith(":OK") || detail.endsWith(":OK_FOREIGN")) -> DiagnosisEventClass.BRIDGED
        else -> DiagnosisEventClass.ROUTINE
    }
}

/** Plain German label for the summary lines. */
internal fun diagnosisLabel(line: DiagnosisLine): String {
    val d = line.detail.substringAfter(':', line.detail)
    return when (line.kind) {
        "failed-dns-question" -> "DNS-Anfrage fehlgeschlagen ($d)"
        "vpn" -> when {
            line.detail.startsWith("stop-requested") -> "VPN getrennt, Auslöser: ${line.detail.substringAfter(':').substringBefore(':')}"
            line.detail.startsWith("revoked") -> "VPN von anderer App oder Android übernommen"
            line.detail.startsWith("reader-failed") -> "Tunnel unterbrochen"
            line.detail.startsWith("always-on-refused") -> "Android-Start des VPN abgelehnt"
            line.detail.startsWith("recovery-helper-timeout") -> "Hilfsprozess kam nicht zurück, VPN getrennt"
            line.detail.startsWith("native-refused-lockdown") -> "Wechsel auf natives DNS wegen Android-Sperre abgelehnt"
            else -> line.detail
        }
        "resolver-health" -> if (line.detail.endsWith(":OK")) "DNS-Anbieter wieder erreichbar nach ${(line.durationMs ?: 0) / 1000} s"
            else "DNS-Anbieter antwortet nicht ($d)"
        "ipv4-tcp", "ipv4-udp" -> "Web-Verbindung abgebrochen ($d)"
        "stale-answer" -> "gespeicherte Antwort geliefert"
        "transport-recovery" -> "Verbindung automatisch wiederhergestellt"
        "doh-fallback" -> if (line.detail.endsWith("OK_FOREIGN")) "Notfall-Anbieter genutzt (max. 30 s gespeichert)" else "DoH-Notfallweg genutzt"
        else -> "${line.kind} ${line.detail}"
    }
}
