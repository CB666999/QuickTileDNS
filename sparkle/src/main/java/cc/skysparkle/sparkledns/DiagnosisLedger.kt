package cc.skysparkle.sparkledns

/** Fixed categories and measurements; separate opt-in public service/filter attribution. */
internal const val MAX_REPEATED_EVENTS = 100

internal class DiagnosisLedger(val startedAt: Long, val durationMs: Long, val wallStart: Long) {
    data class Event(val offsetMs: Long, val kind: String, val detail: String, val durationMs: Long?)
    data class Counts(val ok: Long = 0, val cached: Long = 0, val blocked: Long = 0, val failed: Long = 0,
        val latencySum: Long = 0, val latencyMax: Int = 0,
        val dnssecTest: Long = 0, val otherServfail: Long = 0, val leakTestServfail: Long = 0,
        val localFailed: Long = 0, val resolverFailed: Long = 0, val unclassifiedFailed: Long = 0,
        val transportAttemptsFailed: Long = 0, val bootstrapAttemptsFailed: Long = 0, val bootstrapRecoveries: Long = 0, val transportRecoveries: Long = 0) {
        val otherFailed get() = failed - dnssecTest
        val total get() = ok + cached + blocked + failed
        val average get() = if (ok + failed == 0L) 0L else latencySum / (ok + failed)
    }
    data class Snapshot(val elapsed: Long, val dot: Counts, val doh: Counts, val events: List<Event>,
        val dropped: Long, val probeOk: Long, val probeFailed: Long, val probeSkipped: Long,
        val firstBattery: Int?, val lastBattery: Int?, val longestFailure: Long, val failureOpen: Boolean,
        val samples: Long, val maxSampleGap: Long, val details: Map<String, Long>,
        val servfailReplies: Map<String, Long>,
        val servfailEdeStatus: Map<String, Long>, val servfailEdeCodes: Map<String, Long>,
        val blockedServiceSources: Map<String, Long>)

    private val counts = mutableMapOf("DoT" to Counts(), "DoH" to Counts())
    private val events = ArrayDeque<Event>()
    private val details = linkedMapOf<String, Long>()
    // Fixed source and cause labels, independent of the general detail cap.
    private val servfailReplies = linkedMapOf<String, Long>()
    private val servfailEdeStatus = linkedMapOf<String, Long>()
    private val servfailEdeCodes = linkedMapOf<String, Long>()
    private val blockedServiceSources = linkedMapOf<String, Long>()
    private var dropped = 0L
    private var probeOk = 0L
    private var probeFailed = 0L
    private var probeSkipped = 0L
    private var firstBattery: Int? = null
    private var lastBattery: Int? = null
    private var failureSince: Long? = null
    private var longestFailure = 0L
    private var lastSample: Long? = null
    private var samples = 0L
    private var maxSampleGap = 0L
    private var lastEnvironment: String? = null
    private var closed = false

    private fun accepts(now: Long) = !closed && now >= startedAt && now - startedAt < durationMs

    // The total and its classification are updated under the same lock.
    // A snapshot/session boundary can never subtract an uncounted test reply.
    @Synchronized fun query(now: Long, protocol: String, status: QueryStatus, latency: Int,
        failureSource: String? = null, replyCause: String? = null, edeReport: EdeReport? = null, leakTest: Boolean = false) {
        if (!accepts(now)) return
        val existing = counts[protocol] ?: return
        val ms = latency.coerceAtLeast(0)
        counts[protocol] = when (status) {
            QueryStatus.OK -> existing.copy(ok = existing.ok + 1, latencySum = existing.latencySum + ms,
                latencyMax = maxOf(existing.latencyMax, ms))
            QueryStatus.FAILED -> {
                val authenticated = failureSource in setOf("UPSTREAM", "CACHE", "COALESCED") && replyCause != null
                val test = authenticated && expectedDnssecTestRejection(replyCause!!)
                if (authenticated) {
                    val key = "$protocol:$failureSource:$replyCause"
                    servfailReplies[key] = (servfailReplies[key] ?: 0L) + 1
                    edeReport?.let { report ->
                        val statusKey = "$protocol:$failureSource:${report.status.name}"
                        servfailEdeStatus[statusKey] = (servfailEdeStatus[statusKey] ?: 0L) + 1
                        // Independent per-code statistics. Multi-code replies can
                        // contribute to multiple buckets but never inflate failures.
                        for (code in report.codes.distinct()) {
                            val label = "$protocol:$failureSource:${edeLabel(code)}"
                            // Always retain registered codes; bound unknown/private
                            // codes so hostile responses cannot grow the report.
                            val bucket = if (code in 0..35 || label in servfailEdeCodes ||
                                servfailEdeCodes.size < 512) label else "$protocol:$failureSource:EDE_OVERFLOW"
                            servfailEdeCodes[bucket] = (servfailEdeCodes[bucket] ?: 0L) + 1
                        }
                    }
                }
                existing.copy(failed = existing.failed + 1, latencySum = existing.latencySum + ms,
                    latencyMax = maxOf(existing.latencyMax, ms),
                    dnssecTest = existing.dnssecTest + if (test) 1 else 0,
                    otherServfail = existing.otherServfail + if (authenticated && !test) 1 else 0,
                    leakTestServfail = existing.leakTestServfail + if (authenticated && !test && leakTest) 1 else 0,
                    localFailed = existing.localFailed + if (failureSource == "LOCAL") 1 else 0,
                    resolverFailed = existing.resolverFailed + if (failureSource == "RESOLVER") 1 else 0,
                    unclassifiedFailed = existing.unclassifiedFailed +
                        if (!authenticated && failureSource != "LOCAL" && failureSource != "RESOLVER") 1 else 0)
            }
            QueryStatus.CACHED -> existing.copy(cached = existing.cached + 1)
            QueryStatus.BLOCKED -> existing.copy(blocked = existing.blocked + 1)
        }
    }

    // A test page can repeat one event hundreds of times per second; such
    // floods must not push the rare, meaningful events out of the list.
    private val repeats = HashMap<String, Int>()

    private fun append(now: Long, kind: String, detail: String, duration: Long?) {
        // Only test-page events are capped; everything else stays listed,
        // the report counts real and bridged events from this list.
        val testFlood = diagnosisEventClass(kind, detail) == DiagnosisEventClass.TEST ||
            (kind == "local-dns" && (detail.endsWith(":TEST_PAUSED") || detail.endsWith(":TEST_PACED")))
        if (testFlood) {
            val key = "$kind|$detail"
            val seen = repeats[key] ?: 0
            if (seen >= MAX_REPEATED_EVENTS) return
            if (repeats.size < 4096 || key in repeats) repeats[key] = seen + 1
        }
        if (events.size == 4096) { events.removeFirst(); dropped++ }
        events.addLast(Event((now - startedAt).coerceIn(0, durationMs), kind, detail, duration))
    }

    @Synchronized fun event(now: Long, kind: String, detail: String = "", duration: Long? = null) {
        if (accepts(now)) append(now, kind, detail, duration)
    }

    @Synchronized fun detail(now: Long, protocol: String, kind: String, code: String, duration: Long?) {
        if (!accepts(now)) return
        // Count actual failed exchange attempts separately from failed DNS questions.
        // Retries can recover an attempt, and bootstrap attempts are not client DNS.
        counts[protocol]?.let { previous ->
            when (kind) {
                "transport" -> counts[protocol] = previous.copy(transportAttemptsFailed = previous.transportAttemptsFailed + 1)
                "bootstrap-transport" -> counts[protocol] = previous.copy(bootstrapAttemptsFailed = previous.bootstrapAttemptsFailed + 1)
                "transport-recovery" -> counts[protocol] = previous.copy(transportRecoveries = previous.transportRecoveries + 1)
                "bootstrap-recovery" -> counts[protocol] = previous.copy(bootstrapRecoveries = previous.bootstrapRecoveries + 1)
            }
        }
        val key = "$protocol:$kind:$code"
        // Only fixed program categories are supplied, with a defensive cap.
        val bucket = if (key in details || details.size < 256) key else "other"
        details[bucket] = (details[bucket] ?: 0L) + 1
        append(now, kind, "$protocol:$code", duration)
    }

    @Synchronized fun blockedService(now: Long, protocol: String, attribution: String) {
        if (!accepts(now)) return
        val key = "$protocol:$attribution"
        val bucket = if (key in blockedServiceSources || blockedServiceSources.size < 256)
            key else "OVERFLOW"
        blockedServiceSources[bucket] = (blockedServiceSources[bucket] ?: 0L) + 1
        append(now, "chatgpt-block-source", key, null)
    }

    @Synchronized fun health(now: Long, protocol: String, reason: String?) {
        if (!accepts(now)) return
        if (reason != null) {
            if (failureSince == null) failureSince = now
            append(now, "resolver-health", "$protocol:$reason", null)
        } else {
            val span = failureSince?.let { (now - it).coerceAtLeast(0) }
            if (span != null) longestFailure = maxOf(longestFailure, span)
            failureSince = null
            append(now, "resolver-health", "$protocol:OK", span)
        }
    }

    @Synchronized fun endObservation(now: Long, reason: String) {
        if (!accepts(now)) return
        val since = failureSince ?: return
        val span = (now - since).coerceAtLeast(0)
        longestFailure = maxOf(longestFailure, span)
        failureSince = null
        append(now, "resolver-observation-ended", reason, span)
    }

    @Synchronized fun probe(now: Long, protocol: String, result: String, latency: Long) {
        if (!accepts(now)) return
        when (result) {
            "OK" -> probeOk++
            "SKIPPED" -> probeSkipped++
            else -> probeFailed++
        }
        append(now, "encrypted-probe", "$protocol:$result", latency)
    }

    @Synchronized fun sample(now: Long, environment: String, battery: Int?) {
        if (!accepts(now)) return
        lastSample?.let { maxSampleGap = maxOf(maxSampleGap, now - it) }
        lastSample = now
        samples++
        if (firstBattery == null) firstBattery = battery
        lastBattery = battery ?: lastBattery
        if (environment != lastEnvironment) {
            append(now, "environment", environment, null)
            lastEnvironment = environment
        }
    }

    @Synchronized fun finish(now: Long, reason: String): Snapshot {
        if (!closed) append(now, "finished", reason, null)
        closed = true
        return snapshot(now)
    }

    @Synchronized fun snapshot(now: Long): Snapshot {
        val elapsed = (now - startedAt).coerceIn(0, durationMs)
        val openSpan = failureSince?.let { (startedAt + elapsed - it).coerceAtLeast(0) } ?: 0L
        return Snapshot(elapsed, counts.getValue("DoT"), counts.getValue("DoH"), events.toList(),
            dropped, probeOk, probeFailed, probeSkipped, firstBattery, lastBattery,
            maxOf(longestFailure, openSpan), failureSince != null, samples, maxSampleGap, details.toMap(), servfailReplies.toMap(),
            servfailEdeStatus.toMap(), servfailEdeCodes.toMap(), blockedServiceSources.toMap())
    }
}
