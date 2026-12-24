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
            .put("limitations", "VPN resolver observations, not independent leak/IPv6 proof. Native DNS measured only during existing revalidation. Probe tests encrypted upstream, not complete Android DNS path. Android may suspend monitoring. Battery is whole-device charge. Resolver timing includes local queue wait; details distinguish local errors and transport phases. Failed counts include actual negative SERVFAIL replies, including intentional DNSSEC tests; servfail_replies separates upstream, cached and coalesced replies by test intent and reported EDE reason. No EDE means the precise cause is unknown. servfail_ede_status distinguishes missing OPT, OPT without EDE, malformed and truncated replies. servfail_ede_codes counts each distinct reported numeric code per response and source, not additional DNS failures; unknown/private codes are bounded. EDE is the provider's report, not independent proof, and provider extra text is omitted for privacy. ChatGPT block-source details are opt-in, limited to public known hostnames (other subdomains grouped) and plain filter display labels; use local query history for exact dynamic hosts. The raw failed count is preserved: failed = failed_dnssec_test + failed_other. The latter includes other SERVFAIL, local, resolver and unclassified failures. Failed leak-test SERVFAIL is a subset of other SERVFAIL; the test domain alone does not establish policy or a harmless error. Transport and bootstrap attempt failures are independent observations (a retry may have succeeded), not additional failed queries. Transport recoveries count validated replies within the deadline, including authenticated negative DNS replies; DNS outcome counters remain independent.").toString(2)
    }

    /** TXT export is a readable summary followed by the same chronological evidence as JSON. */
    fun asText(report: String): String {
        val r = JSONObject(report)
        return buildString {
            appendLine("QuickTileDNS ${r.optString("app_version", "2.6")} – Diagnose")
            for (key in listOf("state", "planned_ms", "elapsed_ms", "dot", "doh", "encrypted_probes_ok",
                "encrypted_probes_failed", "encrypted_probes_skipped", "longest_observed_resolver_failure_ms",
                "resolver_failure_open", "battery_start_percent", "battery_last_percent", "environment_samples",
                "max_sample_gap_ms", "events_dropped", "details", "servfail_replies", "servfail_ede_status", "servfail_ede_codes", "chatgpt_block_sources", "bootstrap_endpoint_legend", "limitations")) appendLine("$key: ${r.opt(key)}")
            r.optJSONObject("dot")?.takeIf { it.has("failed_dnssec_test") }?.let { c ->
                appendLine("DoT – Fehlerübersicht:")
                // Every failed question is listed by group; count only ordinary
                // ones, so leak and DNSSEC test pages never inflate this line,
                // whatever their failure cause (SERVFAIL or local deadline).
                val details = r.optJSONObject("details")
                val questions = details?.keys()?.asSequence()
                    ?.filter { it.startsWith("DoT:failed-dns-question:") }?.toList().orEmpty()
                val real = if (questions.isNotEmpty()) questions
                    .filterNot { ":LEAK_TEST:" in it || ":DNSCHECK_TEST:" in it }
                    .sumOf { details!!.optLong(it) }
                else (c.optLong("failed") - c.optLong("failed_dnssec_test") -
                    c.optLong("failed_leak_test_servfail")).coerceAtLeast(0)
                appendLine("  Echte Fehler für Apps (ohne DNSSEC- und Leak-Testdomains): $real von ${c.optLong("total")}")
                appendLine("  DNSSEC-Testablehnungen: ${c.optLong("failed_dnssec_test")}")
                appendLine("  DNS-Leak-Test-SERVFAIL (Teilmenge sonstiger Fehler): ${c.optLong("failed_leak_test_servfail")}")
                appendLine("  Sonstige fehlgeschlagene DNS-Anfragen: ${c.optLong("failed_other")}")
                appendLine("  Davon Resolver-/Transport: ${c.optLong("failed_resolver")}, lokal: ${c.optLong("failed_local")}, sonstige SERVFAIL: ${c.optLong("failed_other_servfail")}, nicht zugeordnet: ${c.optLong("failed_unclassified")}")
                appendLine("  Rohzähler (alle fehlgeschlagenen Anfragen): ${c.optLong("failed")}")
                appendLine("  Fehlgeschlagene interne Verbindungsversuche: DoT ${c.optLong("transport_attempts_failed")}, Bootstrap ${c.optLong("bootstrap_attempts_failed")}")
                if (c.has("transport_recoveries"))
                    appendLine("  Erfolgreiche DoT-Transportwiederholungen: ${c.optLong("transport_recoveries")}")
                if (c.has("bootstrap_recoveries"))
                    appendLine("  Erfolgreich wiederhergestellte Bootstrap-Auflösungen: ${c.optLong("bootstrap_recoveries")}")
                appendLine("  Testablehnungen sind separat ausgewiesen; nicht jede Ablehnung belegt den genauen DNSSEC-Grund.")
            }
            appendLine("Ereignisse (Millisekunden seit Testbeginn):")
            val entries = r.getJSONArray("events")
            for (i in 0 until entries.length()) {
                val e = entries.getJSONObject(i)
                appendLine("${e.optLong("offset_ms")}  ${e.optString("kind")}  ${e.optString("detail")}  ${e.opt("duration_ms")}")
            }
        }
    }
}
