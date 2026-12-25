package cc.skysparkle.sparkledns

// Known intentional DNSSEC test names only; never export the actual hostname.
// See dnscheck.tools/help. The legacy go zone is also used by that test.
internal fun dnssecTestKind(name: String): String? {
    val labels = name.lowercase(java.util.Locale.ROOT).trimEnd('.').split('.')
    if (labels.size != 4 || labels[2] != "dnscheck" || labels[3] != "tools") return null
    if (!labels[1].matches(Regex("(?:go|test(?:-alg(?:13|14|15|18))?(?:-ipv[46])?)"))) return null
    val options = labels[0].split('-')
    val kinds = options.mapNotNull {
        when {
            it == "badsig" -> "BAD_SIGNATURE"
            it.matches(Regex("expiredsig[0-9]*")) -> "EXPIRED_SIGNATURE"
            it == "nosig" -> "MISSING_SIGNATURE"
            else -> null
        }
    }
    return kinds.singleOrNull()
}

// RFC 8914: EDNS option 15 contains a two-byte EDE information code.
// Official labels: https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml
// Keep the numeric code even for a newly assigned or private code. Never
// inspect/export EXTRA-TEXT, which can contain names or account identifiers.
private val edeNames = listOf(
    "OTHER", "UNSUPPORTED_DNSKEY_ALGORITHM", "UNSUPPORTED_DS_DIGEST",
    "STALE_ANSWER", "FORGED_ANSWER", "DNSSEC_INDETERMINATE", "DNSSEC_BOGUS",
    "SIGNATURE_EXPIRED", "SIGNATURE_NOT_YET_VALID", "DNSKEY_MISSING",
    "RRSIG_MISSING", "ZONE_KEY_BIT_MISSING", "NSEC_MISSING", "CACHED_ERROR",
    "NOT_READY", "BLOCKED", "CENSORED", "FILTERED", "PROHIBITED",
    "STALE_NXDOMAIN", "NOT_AUTHORITATIVE", "NOT_SUPPORTED", "NO_REACHABLE_AUTHORITY",
    "NETWORK_ERROR", "INVALID_DATA", "SIGNATURE_EXPIRED_BEFORE_VALID",
    "TOO_EARLY", "UNSUPPORTED_NSEC3_ITERATIONS", "POLICY_UNSATISFIED",
    "SYNTHESIZED", "INVALID_QUERY_TYPE", "RATE_LIMITED", "OVER_QUOTA",
    "NEGATIVE_TRUST_ANCHOR", "NEW_DELEGATION_ONLY", "BLOCKED_BY_UPSTREAM"
)

internal fun edeLabel(code: Int): String =
    "EDE_${code}:${edeNames.getOrNull(code) ?: if (code in 49152..65535) "PRIVATE_USE" else "UNKNOWN"}"

internal enum class EdeStatus { PRESENT, NO_OPT, OPT_WITHOUT_EDE, MALFORMED, TRUNCATED, NOT_SERVFAIL }
internal data class EdeReport(val status: EdeStatus, val codes: List<Int> = emptyList()) {
    // Preserve the existing primary DNSSEC grouping; report ALL distinct
    // codes separately even when a DNSSEC code takes precedence here.
    val primary: Int? get() = codes.firstOrNull { it == 1 || it == 2 || it in 5..12 } ?: codes.firstOrNull()
}

// Bounds check the original authenticated SERVFAIL. A malformed packet must
// never produce a partially parsed error reason. One valid OPT is permitted.
internal fun servfailEdeReport(response: ByteArray): EdeReport {
    val malformed = EdeReport(EdeStatus.MALFORMED)
    if (response.size !in 12..65535) return malformed
    if (!DnsMessage.isResponse(response) || DnsMessage.rcode(response) != DnsMessage.RCODE_SERVFAIL)
        return EdeReport(EdeStatus.NOT_SERVFAIL)
    if ((response[2].toInt() and 2) != 0) return EdeReport(EdeStatus.TRUNCATED)
    var pos = 12
    repeat(u16(response, 4)) {
        pos = (skipName(response, pos) ?: return malformed) + 4
        if (pos > response.size) return malformed
    }
    val ordinary = u16(response, 6) + u16(response, 8)
    val total = ordinary + u16(response, 10)
    val codes = linkedSetOf<Int>()
    var optSeen = false
    repeat(total) { index ->
        if (pos >= response.size) return malformed
        val start = pos
        pos = skipName(response, pos) ?: return malformed
        if (pos + 10 > response.size) return malformed
        val type = u16(response, pos)
        val end = pos + 10 + u16(response, pos + 8)
        if (end > response.size) return malformed
        if (type == 41) {
            if (optSeen || index < ordinary || response[start].toInt() != 0) return malformed
            optSeen = true
            var option = pos + 10
            while (option < end) {
                if (option + 4 > end) return malformed
                val code = u16(response, option)
                val size = u16(response, option + 2)
                option += 4
                if (option + size > end) return malformed
                if (code == 15) {
                    if (size < 2) return malformed
                    codes.add(u16(response, option))
                }
                option += size
            }
        }
        pos = end
    }
    if (pos != response.size) return malformed
    return EdeReport(when {
        codes.isNotEmpty() -> EdeStatus.PRESENT
        optSeen -> EdeStatus.OPT_WITHOUT_EDE
        else -> EdeStatus.NO_OPT
    }, codes.toList())
}

internal fun servfailEde(response: ByteArray): Int? = servfailEdeReport(response).primary

// A known test identifies intent, not the upstream cause. Only an explicit EDE
// establishes the resolver's reported DNSSEC reason; absent EDE stays unknown.
internal fun servfailCause(name: String, response: ByteArray): String =
    servfailCause(name, servfailEdeReport(response))

internal fun servfailCause(name: String, report: EdeReport): String {
    val test = dnssecTestKind(name)
    val ede = report.primary
    val reason = when {
        ede != null && (ede == 1 || ede == 2 || ede in 5..12) -> "DNSSEC_EDE_$ede"
        report.status == EdeStatus.MALFORMED -> "MALFORMED_EDE"
        report.status == EdeStatus.TRUNCATED -> "TRUNCATED_EDE"
        ede == null -> "UNSPECIFIED"
        else -> "OTHER_EDE"
    }
    return if (test == null) reason else "DNSSEC_TEST_$test:$reason"
}

// The name proves test intent, not the precise reason for the negative answer.
// A contradictory non-DNSSEC EDE remains an ordinary failure, not a test pass.
internal fun expectedDnssecTestRejection(cause: String): Boolean {
    val parts = cause.split(':')
    if (parts.size != 2 || parts[0] !in setOf(
            "DNSSEC_TEST_BAD_SIGNATURE", "DNSSEC_TEST_EXPIRED_SIGNATURE", "DNSSEC_TEST_MISSING_SIGNATURE")) return false
    return parts[1] == "UNSPECIFIED" || parts[1] in (listOf(1, 2) + (5..12)).map { "DNSSEC_EDE_$it" }
}
