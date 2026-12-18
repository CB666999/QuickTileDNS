package com.rbn.qtsettings.feature.dns.presentation

import cc.skysparkle.sparkledns.QueryEntry
import cc.skysparkle.sparkledns.QueryStatus

/** Presentation only: keep every logged query and its individual response. */
internal data class QueryHistoryGroup(val entries: List<QueryEntry>, val older: Boolean) {
    val newest: QueryEntry get() = entries.first()
    val types: List<Int> get() = entries.map { it.type }.distinct().sorted()
}

private data class QueryGroupKey(
    val domain: String, val second: Long, val status: QueryStatus, val uid: Int,
    val resolver: String, val protocol: String, val sources: Set<String>, val older: Boolean
)

/**
 * The log is newest first. Collect matching requests within the same displayed second,
 * even when a different domain was queried between them. Never combine different
 * decisions, applications, upstreams or older retained block summaries.
 */
internal fun groupQueryEntries(entries: List<QueryEntry>, oldestRecentId: Long? = null): List<QueryHistoryGroup> {
    return entries.groupBy { entry ->
        QueryGroupKey(entry.domain, entry.time / 1000, entry.status, entry.uid,
            entry.resolver, entry.protocol, entry.sources.toSet(),
            oldestRecentId != null && entry.id < oldestRecentId)
    }.map { (key, queries) -> QueryHistoryGroup(queries, key.older) }
}
