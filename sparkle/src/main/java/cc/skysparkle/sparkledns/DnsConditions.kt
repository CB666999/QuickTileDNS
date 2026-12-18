package cc.skysparkle.sparkledns

import java.io.DataOutputStream
import java.io.IOException
import java.nio.LongBuffer

// Stable mask positions in the on-disk format. Unknown QTYPEs share the top bit.
// This intentionally does not interpret browser context (initiator, URLs, resource types).
private val conditionTypes = DnsMessage.filterTypes()
private val names = conditionTypes.map(DnsMessage::typeName)
private fun bit(type: Int) = 1L shl conditionTypes.indexOf(type).let { if (it < 0) 63 else it }

private fun typeMask(value: String): Long? {
    val negative = value.startsWith('~')
    var mask = 0L
    for (token in value.split('|')) {
        if (token.startsWith('~') != negative) return null
        val index = names.indexOf(token.removePrefix("~").uppercase())
        if (index < 0) return null
        mask = mask or (1L shl index)
    }
    return if (negative) mask.inv() else mask
}

private const val HEADER = 0x5154444E53523031L // QTDNSR01
private const val WIDTH = 5
private const val LIMIT = 50000

// One row per suffix, scoped to a single list. Never expand a negative mask into
// a finite list of allowed types. Keep ordinary lists in their original flat format.
internal class DnsConditions {
    private val rows = sortedMapOf<Long, LongArray>()

    fun parse(line: String, emit: (String) -> Unit) {
        val exception = line.startsWith("@@||")
        val base = line.substringBefore('$')
        if (!base.endsWith('^')) return
        val host = base.substring(if (exception) 4 else 2, base.lastIndex).lowercase()
        if (BlocklistParser.normalize(host) != host) return
        var important = false
        var types: Long? = null
        if ('$' in line) {
            for (option in line.substringAfter('$').split(',')) {
                when {
                    option == "important" && !important -> important = true
                    option.startsWith("dnstype=") && types == null ->
                        types = typeMask(option.substringAfter('=')) ?: return
                    else -> return // never widen an unknown/mixed condition
                }
            }
        }
        if (!exception && !important && types == null) {
            emit(host)
            return
        }
        val row = rows.getOrPut(DomainHash.of(host)) {
            if (rows.size >= LIMIT) throw IOException("Too many conditions")
            LongArray(4)
        }
        val slot = (if (important) 2 else 0) + (if (exception) 1 else 0)
        row[slot] = row[slot] or (types ?: -1L)
    }

    fun addCandidates(plain: (Long) -> Boolean, add: (Long) -> Unit) {
        for ((hash, row) in rows) {
            if (plain(hash)) row[0] = -1L
            else if (row[0] != 0L || row[2] != 0L) add(hash)
        }
    }

    fun write(out: DataOutputStream, count: Int) {
        if (rows.isEmpty()) return
        out.writeLong(HEADER)
        out.writeLong(count.toLong())
        for ((hash, masks) in rows) {
            out.writeLong(hash)
            for (mask in masks) out.writeLong(mask)
        }
    }
}

internal fun decodeList(data: LongBuffer, checksum: String): BlocklistStore.LoadedList {
    if (data.limit() == 0 || data[0] != HEADER) return BlocklistStore.LoadedList(data, checksum)
    if (data.limit() < 2 || data[1] !in 1L..BlocklistStore.MAX_LIST_DOMAINS.toLong()) throw IOException("Invalid index")
    val offset = data.limit() - data[1].toInt()
    if (offset <= 2 || (offset - 2) % WIDTH != 0 || (offset - 2) / WIDTH > LIMIT) throw IOException("Invalid conditions")
    val rows = data.duplicate().apply { position(2); limit(offset) }.slice()
    val base = data.duplicate().apply { position(offset) }.slice()
    return BlocklistStore.LoadedList(base, checksum, rows)
}

private fun BlocklistStore.LoadedList.conditionOffset(hash: Long): Int {
    var left = 0
    var right = conditions.limit() / WIDTH
    while (left < right) {
        val mid = (left + right) ushr 1
        if (conditions[mid * WIDTH] < hash) left = mid + 1 else right = mid
    }
    val pos = left * WIDTH
    return if (pos < conditions.limit() && conditions[pos] == hash) pos else -1
}

internal fun BlocklistStore.LoadedList.hasCondition(name: String): Boolean {
    val end = nameEnd(name)
    var start = 0
    while (true) {
        if (conditionOffset(DomainHash.of(name, start, end)) >= 0) return true
        val dot = name.indexOf('.', start)
        if (dot < 0 || dot >= end) return false
        start = dot + 1
    }
}

internal fun BlocklistStore.LoadedList.blocks(name: String, type: Int): Boolean {
    if (conditions.limit() == 0) return isBlockedIn(name, buffer, EMPTY_HASHES)
    val mask = bit(type)
    var block = false
    var exception = false
    var priority = false
    val end = nameEnd(name)
    var start = 0
    while (true) {
        val hash = DomainHash.of(name, start, end)
        val pos = conditionOffset(hash)
        if (pos >= 0) {
            if (conditions[pos + 4] and mask != 0L) return false
            priority = priority || conditions[pos + 3] and mask != 0L
            exception = exception || conditions[pos + 2] and mask != 0L
            block = block || conditions[pos + 1] and mask != 0L
        } else if (buffer.containsSorted(hash)) block = true
        val dot = name.indexOf('.', start)
        if (dot < 0 || dot >= end) break
        start = dot + 1
    }
    return priority || (block && !exception)
}

private val EMPTY_HASHES = LongArray(0)
