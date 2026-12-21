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
// Bounds check the original authenticated response; never inspect/log EDE text.
// Multiple EDEs are allowed; prefer an explicit DNSSEC reason if present.
internal fun servfailEde(response: ByteArray): Int? {
    if (response.size < 12 || !DnsMessage.isResponse(response) ||
        DnsMessage.rcode(response) != DnsMessage.RCODE_SERVFAIL ||
        (response[2].toInt() and 2) != 0) return null
    var pos = 12
    repeat(u16(response, 4)) {
        pos = (skipName(response, pos) ?: return null) + 4
        if (pos > response.size) return null
    }
    val ordinary = u16(response, 6) + u16(response, 8)
    val total = ordinary + u16(response, 10)
    var first: Int? = null
    var dnssec: Int? = null
    repeat(total) { index ->
        if (pos >= response.size) return null
        val start = pos
        pos = skipName(response, pos) ?: return null
        if (pos + 10 > response.size) return null
        val type = u16(response, pos)
        val end = pos + 10 + u16(response, pos + 8)
        if (end > response.size) return null
        // OPT is legal only in the additional section with root owner.
        if (type == 41 && index >= ordinary && response[start].toInt() == 0) {
            var option = pos + 10
            while (option < end) {
                if (option + 4 > end) return null
                val code = u16(response, option)
                val size = u16(response, option + 2)
                option += 4
                if (option + size > end) return null
                if (code == 15) {
                    if (size < 2) return null
                    val info = u16(response, option)
                    if (first == null) first = info
                    if (dnssec == null && (info == 1 || info == 2 || info in 5..12)) dnssec = info
                }
                option += size
            }
        }
        pos = end
    }
    if (pos != response.size) return null
    return dnssec ?: first
}

// A known test identifies intent, not the upstream cause. Only an explicit EDE
// establishes the resolver's reported DNSSEC reason; absent EDE stays unknown.
internal fun servfailCause(name: String, response: ByteArray): String {
    val test = dnssecTestKind(name)
    val ede = servfailEde(response)
    val reason = when {
        ede != null && (ede == 1 || ede == 2 || ede in 5..12) -> "DNSSEC_EDE_$ede"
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
