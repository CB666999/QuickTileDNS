package cc.skysparkle.sparkledns

import android.content.Context
import androidx.core.content.edit
import android.content.SharedPreferences
import android.util.Log
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import okhttp3.Request
import okio.BufferedSource
import okio.source
import okio.buffer
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.LongBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

// A switched-off list keeps its file, so switching it on again needs no download
data class RemoteList @JvmOverloads constructor(
    val url: String, val count: Int, val updated: Long, val enabled: Boolean = true,
    val autoStart: Boolean = false,
) {
    val local get() = url.startsWith("local:")
    val pending get() = count == 0 && !local
    val refreshable get() = enabled && !local && !pending
    val scheduled get() = refreshable || (pending && autoStart)

    internal fun replaceWith(fresh: RemoteList, activate: Boolean): RemoteList {
        require(url == fresh.url && fresh.count > 0)
        return fresh.copy(enabled = enabled || ((activate || autoStart) && pending), autoStart = false)
    }
}

internal fun listFailure(error: Exception): String = when {
    error.message == "Filter refresh retained" -> "Aktualisierung fehlgeschlagen – bisherige Filter aktiv"
    error.message == "List shrink" -> "Mehr als 25 % weniger Regeln. Bisherige Liste bleibt aktiv. Quelle prüfen."
    error is javax.net.ssl.SSLException -> "TLS-Verbindung fehlgeschlagen"
    error is java.net.SocketTimeoutException -> "Zeitüberschreitung beim Download"
    error is java.net.UnknownHostException -> "Keine IPv4-Antwort über verschlüsseltes DNS. Anbieter (z. B. Quad9 oder NextDNS) und Filter prüfen."
    error.message == "Offline" -> "Keine Netzwerkverbindung"
    error.message == "Transfer stopped" || error.message == "Canceled" -> "Netzwerk gewechselt. Erneut versuchen."
    error.message == "HTML response" -> "Webseite statt Filterliste erhalten. Download-Adresse prüfen."
    error.message == "No domains found" -> "Keine gültigen Domains gefunden"
    error.message == "Too many conditions" -> "Mehr als 50.000 bedingte Domains. Bisherige Liste bleibt aktiv."
    error.message == "List too large" -> "Liste ist zu groß"
    error.message?.matches(Regex("HTTP [0-9]{3}")) == true -> "Server meldet ${error.message}"
    else -> "Quelle oder Speicher prüfen"
}

// Blocks a domain together with all its subdomains. Changes apply instantly, no reconnect needed.
// Domains are kept as sorted 64-bit hashes in files that are memory-mapped, not read into the heap:
// lists with millions of entries cost page cache, not app memory, so low-end phones cope too.
// Own rules apply to the entire suffix. Independent subscriptions can disappear or be disabled.
internal fun compactRules(domains: Collection<String>): List<String> {
    val all = domains.toHashSet()
    return all.filterNot { domain ->
        var dot = domain.indexOf('.')
        while (dot >= 0) {
            if (domain.substring(dot + 1) in all) return@filterNot true
            dot = domain.indexOf('.', dot + 1)
        }
        false
    }.sorted()
}

// Retain only a previously verified snapshot of the exact same enabled list set.
internal fun mayRetainFilterSnapshot(ready: Boolean, damaged: Boolean,
    indexed: Set<String>, required: Set<String>): Boolean =
    ready && !damaged && indexed == required

object Blocklist {
    const val ALL_LISTS = "*"

    private val scope = CoroutineScope(
        SupervisorJob() + Dispatchers.IO + CoroutineExceptionHandler { _, e -> Log.e("SkysparkleDNS", "Blocklist task failed", e) }
    )
    private val lock = Any()

    // Domain previews track committed rule changes independently of DNS traffic.
    private val _ruleRevision = MutableStateFlow(0L)
    val ruleRevision: StateFlow<Long> = _ruleRevision
    private fun rulesChanged() = _ruleRevision.update { it + 1 }

    private val _enabled = MutableStateFlow(true)
    val enabled: StateFlow<Boolean> = _enabled

    private val _custom = MutableStateFlow<List<String>>(emptyList())
    val custom: StateFlow<List<String>> = _custom

    private val _lists = MutableStateFlow<List<RemoteList>>(emptyList())
    val lists: StateFlow<List<RemoteList>> = _lists

    private val _total = MutableStateFlow(0)
    val total: StateFlow<Int> = _total

    // URL being downloaded, ALL_LISTS while updating everything, null when idle
    private val _busy = MutableStateFlow<String?>(null)
    val busy: StateFlow<String?> = _busy

    // Reason of the last failed download, null after a success
    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error

    // Downloaded lists and own domains are kept apart, so editing a few own domains
    // does not rebuild a set that can hold millions of entries
    @Volatile
    private var index = FilterIndex(EMPTY_SET, emptyMap(), emptyMap())
    private val listHashes get() = index.merged

    @Volatile
    private var customHashes = LongArray(0)
    private var loaded = false

    // False until the saved lists have been read at start-up
    private val _ready = MutableStateFlow(false)
    val ready: StateFlow<Boolean> = _ready

    private val _allowed = MutableStateFlow<List<String>>(emptyList())
    val allowed: StateFlow<List<String>> = _allowed
    @Volatile private var allowedHashes = LongArray(0)

    private val temporary = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private val _progress = MutableStateFlow(0)
    val progress: StateFlow<Int> = _progress
    val damaged = MutableStateFlow(false)
    val failures = MutableStateFlow<Set<String>>(emptySet())

    fun allowFor(input: String, minutes: Int): Boolean {
        val domain = BlocklistParser.normalize(input) ?: return false
        if (minutes !in setOf(5, 15, 60)) return false
        temporary[domain] = android.os.SystemClock.elapsedRealtime() + minutes * 60_000L
        rulesChanged()
        return true
    }

    fun revokeTemporary(domain: String) {
        if (temporary.remove(domain) != null) rulesChanged()
    }
    fun remaining(): Map<String, Long> {
        val now = android.os.SystemClock.elapsedRealtime()
        temporary.entries.removeIf { it.value <= now }
        return temporary.mapValues { (it.value - now + 59999) / 60000 }
    }

    private fun temporaryMatch(name: String): Boolean = temporaryExpiry(name) != null

    fun sources(context: Context, input: String): List<String> {
        ensureLoaded(context)
        val name = BlocklistParser.normalize(input) ?: return emptyList()
        return index.matches(name)
    }

    private val _titles = MutableStateFlow<Map<String, String>>(emptyMap())
    val titles: StateFlow<Map<String, String>> = _titles

    private fun titlesFor(prefs: Prefs): Map<String, String> {
        val names = _lists.value.associate { it.url to (prefs.label(it.url) ?: FilterFiles.name(it.url)) }
        val counts = names.values.groupingBy { it }.eachCount()
        val used = mutableSetOf("Eigene Sperrliste")
        return names.mapValues { (_, name) ->
            var number = 1
            var title = if (counts[name] == 1) name else "$name · $number"
            while (!used.add(title)) title = "$name · ${++number}"
            title
        }
    }

    private fun refreshTitles(prefs: Prefs) {
        val titles = titlesFor(prefs)
        index = index.copy(labels = titles)
        rulesChanged()
        _titles.value = titles
    }

    fun rename(context: Context, url: String, title: String) = synchronized(lock) {
        val prefs = Prefs(context)
        prefs.rename(url, title)
        refreshTitles(prefs)
    }

    fun blockLocally(question: DnsMessage.Question, uid: Int) = localResponseCode(question, uid) != null

    // A type-specific denial must not be cached as NXDOMAIN for every other type.
    internal fun localResponseCode(question: DnsMessage.Question, uid: Int, protocol: String? = null): Int? =
        decisionCode(question.name, question.type, if (QueryLog.recording) question else null, uid,
            if (protocol != null && DnsDiagnosis.wantsBlockedService(question))
                ({ sources: List<String> -> DnsDiagnosis.blockedService(protocol, question, sources) }) else null)

    private fun decisionCode(name: String, type: Int, log: DnsMessage.Question?, uid: Int,
        diagnose: ((List<String>) -> Unit)? = null): Int? {
        if (!_enabled.value || temporaryMatch(name) || isBlockedIn(name, EMPTY_SET, allowedHashes)) return null
        val current = index
        val custom = customHashes
        if (!isBlockedIn(name, current.merged, custom)) return null
        val scoped = current.hasCondition(name)
        val code = if (scoped) 0 else DnsMessage.RCODE_NXDOMAIN
        if (log != null || diagnose != null) {
            val sources = current.names(name, custom, type)
            if (sources.isEmpty()) return null
            if (log != null) QueryLog.record(log, QueryStatus.BLOCKED, 0, uid, code, resolver = "", protocol = "", blockedBy = sources)
            diagnose?.invoke(sources)
        } else if (scoped && !current.confirmed(name, type, custom)) return null
        return code
    }

    internal fun sourceNames(name: String, type: Int = 1): List<String> = index.names(name, customHashes, type)

    // A temporary exception can expire without a rule edit or an incoming packet.
    private fun temporaryExpiry(name: String): Long? {
        if (temporary.isEmpty()) return null
        var suffix = name.trimEnd('.')
        var latest = 0L
        while (true) {
            latest = maxOf(latest, temporary[suffix] ?: 0L)
            if ('.' !in suffix) return latest.takeIf { it > android.os.SystemClock.elapsedRealtime() }
            suffix = suffix.substringAfter('.')
        }
    }

    /** Evaluate locally. Never resolve a domain entered in diagnostics. */
    fun inspect(input: String): FilterDecision = inspect(input, 1)

    fun inspect(input: String, type: Int): FilterDecision {
        val name = requireNotNull(BlocklistParser.normalize(input))
        val matches = sourceNames(name, type)
        val expiry = temporaryExpiry(name)
        val exception = when {
            expiry != null -> "Zeitweise erlaubt"
            isBlockedIn(name, EMPTY_SET, allowedHashes) -> "Domain-Ausnahme"
            else -> null
        }
        return FilterDecision(name, matches, exception, _enabled.value, ready.value && !damaged.value, expiry)
    }

    fun importDomains(context: Context, text: String, allow: Boolean): Int = synchronized(lock) {
        val store = BlocklistStore(context)
        ensureLoaded(store)
        // A domain-only editor cannot retain DNS type or resource conditions.
        // Filter entire lines before splitting so a comma never detaches a modifier.
        val domains = text.lineSequence().filterNot {
            '$' in it || "@@" in it || "##" in it || "#@#" in it || "||" in it && '/' in it
        }.flatMap { it.substringBefore('#').splitToSequence(',', ';', ' ', '\t') }
            .mapNotNull { BlocklistParser.normalize(it.trim()) }.distinct().take(10001).toSet()
        require(domains.size <= 10000)
        if (domains.isEmpty()) return 0
        if (allow) saveAllowed(store, (_allowed.value + domains).distinct().sorted())
        else {
            val updated = compactRules(_custom.value + domains)
            store.saveCustom(updated)
            _custom.value = updated
            updateCustomHashes()
        }
        domains.size
    }

    fun isBlocked(name: String): Boolean = decisionCode(name, 1, null, -1) != null

    internal fun restore(context: Context, entries: List<Triple<String, String, Boolean>>,
                         allowed: List<String>, blocked: List<String>, startApproved: Boolean) = synchronized(lock) {
        val store = BlocklistStore(context)
        ensureLoaded(store)
        check(_busy.value == null)
        val combined = compactRules(_custom.value + blocked)
        store.saveCustom(combined)
        _custom.value = combined
        updateCustomHashes()
        saveAllowed(store, (_allowed.value + allowed).distinct().sorted())
        // Never initiate network requests from an imported file without user review.
        // Old URLs also identify files, checksums and labels. Keep those keys on upgrade.
        val existing = _lists.value.associateBy { FilterFiles.source(it.url) }
        val imports = entries.distinctBy { FilterFiles.source(it.first) }
        val requested = if (startApproved) entries.filter { it.third }.map { FilterFiles.source(it.first) }.toSet() else emptySet()
        val additions = imports.map { FilterFiles.source(it.first) }.filterNot { it in existing }
            .map { RemoteList(it, 0, 0, false, it in requested) }
        val updated = _lists.value.map {
            if (it.pending && FilterFiles.source(it.url) in requested) it.copy(autoStart = true) else it
        } + additions
        store.saveLists(updated)
        _lists.value = updated
        imports.forEach {
            val source = FilterFiles.source(it.first)
            val key = existing[source]?.url ?: source
            if (source !in existing || store.labels.label(key) == null) store.labels.rename(key, it.second)
        }
        refreshTitles(store.labels)
    }

    fun addAllowed(context: Context, input: String): Boolean = synchronized(lock) {
        val domain = BlocklistParser.normalize(input) ?: return false
        val store = BlocklistStore(context)
        ensureLoaded(store)
        saveAllowed(store, (_allowed.value + domain).distinct().sorted())
        true
    }

    fun removeAllowed(context: Context, domain: String) = synchronized(lock) {
        val store = BlocklistStore(context)
        ensureLoaded(store)
        saveAllowed(store, _allowed.value - domain)
    }

    private fun saveAllowed(store: BlocklistStore, domains: List<String>) {
        store.saveAllowed(domains)
        allowedHashes = LongArray(domains.size) { DomainHash.of(domains[it]) }.sortUnique()
        _allowed.value = domains
        rulesChanged()
    }

    // Reads the saved lists unless something did already, such as the background update job
    fun ensureLoaded(context: Context) {
        synchronized(lock) { ensureLoaded(BlocklistStore(context)) }
    }

    fun setEnabled(context: Context, value: Boolean) {
        BlocklistStore(context).enabled = value
        _enabled.value = value
        rulesChanged()
    }

    fun addCustom(context: Context, input: String): Boolean = synchronized(lock) {
        val domain = BlocklistParser.normalize(input) ?: return false
        val store = BlocklistStore(context)
        ensureLoaded(store)
        val updated = compactRules(_custom.value + domain)
        store.saveCustom(updated)
        _custom.value = updated
        updateCustomHashes()
        true
    }

    fun removeCustom(context: Context, domain: String) = synchronized(lock) {
        val store = BlocklistStore(context)
        ensureLoaded(store)
        val updated = _custom.value - domain
        store.saveCustom(updated)
        _custom.value = updated
        updateCustomHashes()
    }

    fun removeList(context: Context, url: String) = synchronized(lock) {
        val store = BlocklistStore(context)
        ensureLoaded(store)
        failures.value -= url
        if (failures.value.isEmpty()) _error.value = null
        Prefs(context).rename(url, "")
        store.deleteListFile(url)
        val updated = _lists.value.filter { it.url != url }
        store.saveLists(updated)
        _lists.value = updated
        reloadListHashes(store)
        Unit
    }

    fun setAutoStart(context: Context, url: String, start: Boolean) = synchronized(lock) {
        val store = BlocklistStore(context)
        ensureLoaded(store)
        val updated = _lists.value.map {
            if (it.pending && it.url == url) it.copy(autoStart = start) else it
        }
        if (store.saveLists(updated)) _lists.value = updated
    }

    fun setListEnabled(context: Context, url: String, value: Boolean) = synchronized(lock) {
        val store = BlocklistStore(context)
        ensureLoaded(store)
        val updated = _lists.value.map { if (it.url == url) it.copy(enabled = value) else it }
        store.saveLists(updated)
        _lists.value = updated
        reloadListHashes(store)
        Unit
    }

    /**
     * Once per installation: subscribe the HaGeZi DNS bypass list (downloaded
     * and activated by the next due update) and keep the user's VPN app reachable.
     * A user who removes the list later keeps that choice.
     */
    fun addBypassProtectionOnce(context: Context) {
        val app = context.applicationContext
        val flags = app.getSharedPreferences("filter_upgrades", Context.MODE_PRIVATE)
        if (flags.getBoolean(BYPASS_UPGRADE_KEY, false)) return
        addLists(app, listOf(FilterFiles.BYPASS), startApproved = true)
        FilterFiles.BYPASS_DEFAULT_EXCEPTIONS.forEach { addAllowed(app, it) }
        flags.edit().putBoolean(BYPASS_UPGRADE_KEY, true).apply()
    }
    private const val BYPASS_UPGRADE_KEY = "hagezi_bypass_2_7_23"

    /** Adding a subscription never depends on VPN consent, DNS or the network. */
    fun addLists(context: Context, urls: Collection<String>, startApproved: Boolean = false): Int = synchronized(lock) {
        val store = BlocklistStore(context.applicationContext)
        ensureLoaded(store)
        val targets = urls.map { FilterFiles.source(it.trim()) }.distinct()
        require(targets.all(FilterFiles::valid))
        val existing = _lists.value.map { FilterFiles.source(it.url) }.toSet()
        val additions = targets.filterNot { it in existing }.map { RemoteList(it, 0, 0, false, startApproved) }
        if (additions.isEmpty()) return 0
        val updated = _lists.value + additions
        check(store.saveLists(updated))
        _lists.value = updated
        refreshTitles(store.labels)
        _error.value = null
        additions.size
    }

    /** Stream a user-selected file once. No URI access or network subscription is retained. */
    fun importFile(context: Context, uri: android.net.Uri, label: String): RemoteList {
        val key = "local:" + java.util.UUID.randomUUID()
        check(_busy.compareAndSet(null, key))
        FilterMemory.transfer.begin()
        try {
            _progress.value = 0
            _error.value = null
            val store = BlocklistStore(context.applicationContext)
            val item = requireNotNull(context.contentResolver.openInputStream(uri)).source().buffer().use {
                store.readList(key, it, TransferGuard()) { n -> _progress.value = n }
            }
            Prefs(context).rename(key, label)
            commit(store, listOf(item), addNew = true)
            return item
        } catch (e: Exception) {
            _error.value = "Dateiimport · ${listFailure(e)}"
            throw e
        } finally {
            FilterMemory.transfer.sample(finish = true)
            _busy.value = null
        }
    }

    fun startDue(context: Context) {
        val app = context.applicationContext
        scope.launch { AutoUpdate.runIfDue(app) }
    }

    // Downloads run in the background, outside the lock, so editing own domains never waits for them.
    // Returns false when another download is already running.
    fun download(context: Context, url: String): Boolean {
        val target = url.trim()
        if (!FilterFiles.valid(target)) return false
        if (Prefs(context).resolve().url.isBlank()) {
            _error.value = "Für den Download in QuickTile einen DNS-Anbieter wählen."
            return false
        }
        if (!_busy.compareAndSet(null, target)) return false
        FilterMemory.transfer.begin()
        _progress.value = 0
        _error.value = null
        val store = BlocklistStore(context.applicationContext)
        val previous = _lists.value.firstOrNull { it.url == target }
        scope.launch {
            try {
                val list = store.download(target, previous) { _progress.value = it }
                failures.value -= target
                commit(store, listOf(list), addNew = previous == null, activate = previous?.pending == true)
            } catch (e: Exception) {
                failures.value += target
                _error.value = (if (previous?.pending != false) "Erster Download" else "Aktualisierung") + " · " + listFailure(e)
            } finally {
                FilterMemory.transfer.sample(finish = true)
                _busy.value = null
            }
        }
        return true
    }

    // Switched-off lists are skipped: nobody uses them until they are switched on again
    fun updateAll(context: Context): Boolean {
        val current = _lists.value.filter { it.refreshable }
        if (current.isEmpty() || !_busy.compareAndSet(null, ALL_LISTS)) return false
        FilterMemory.transfer.begin()
        _progress.value = 0
        _error.value = null
        val store = BlocklistStore(context.applicationContext)
        scope.launch {
            try {
                val fresh = current.mapNotNull { list ->
                    try {
                        store.download(list.url, list) { _progress.value = it }.also { failures.value -= list.url }
                    } catch (e: Exception) {
                        failures.value += list.url
                        _error.value = FilterFiles.name(list.url) + " · " + listFailure(e)
                        null
                    }
                }
                commit(store, fresh)
            } catch (e: IOException) {
                _error.value = if (e.message == "Filter refresh retained") listFailure(e) else "Aktualisierung fehlgeschlagen"
            } finally {
                FilterMemory.transfer.sample(finish = true)
                _busy.value = null
            }
        }
        return true
    }

    // A failed list gets its own retry deadline. Manual refresh bypasses these deadlines.
    fun updateAllNow(context: Context, guard: TransferGuard = TransferGuard()): Boolean {
        val store = BlocklistStore(context.applicationContext)
        synchronized(lock) { ensureLoaded(store) }
        if (!_busy.compareAndSet(null, ALL_LISTS)) return true
        try {
            val prefs = Prefs(context)
            guard.restrict(prefs.wifi, prefs.updateWifiOnly)
            val now = System.currentTimeMillis()
            val current = _lists.value.filter { it.due(now, prefs.updateInterval, store.retryAfter(it.url)) }
            if (current.isEmpty()) return true
            FilterMemory.transfer.begin()
            _error.value = null
            _progress.value = 0
            val fresh = mutableListOf<RemoteList>()
            for (list in current) {
                if (!AutoUpdate.eligible(context)) break
                try {
                    guard.checkActive()
                    fresh += store.download(list.url, list, guard) { _progress.value = it }
                    failures.value -= list.url
                } catch (e: Exception) {
                    store.defer(list.url)
                    failures.value += list.url
                    _error.value = FilterFiles.name(list.url) + " · " + listFailure(e)
                    if (runCatching { guard.checkActive() }.isFailure) break
                }
            }
            if (fresh.isNotEmpty()) commit(store, fresh)
            return fresh.size == current.size
        } catch (e: IOException) {
            _error.value = if (e.message == "Filter refresh retained") listFailure(e) else "Aktualisierung fehlgeschlagen"
            return false
        } finally {
            FilterMemory.transfer.sample(finish = true)
            _busy.value = null
        }
    }

    private fun commit(store: BlocklistStore, fresh: List<RemoteList>, addNew: Boolean = false, activate: Boolean = false) = synchronized(lock) {
        ensureLoaded(store)
        val byUrl = fresh.associateBy { it.url }
        val kept = _lists.value.map { old -> byUrl[old.url]?.let { old.replaceWith(it, activate) } ?: old }
        val added = if (!addNew) emptyList() else fresh.filter { new -> kept.none { it.url == new.url } }
        val updated = kept + added
        val previous = _lists.value
        val retain = mayRetainFilterSnapshot(_ready.value, damaged.value, index.parts.keys,
            updated.filter { it.enabled }.map { it.url }.toSet())
        if (!store.saveLists(updated)) throw IOException("Storage unavailable")
        _lists.value = updated
        if (!reloadListHashes(store, retain)) {
            // Old mappings survive atomic file replacement; keep them only during
            // refresh of the same enabled set, never after adding missing rules.
            if (retain) {
                _lists.value = previous
                if (!store.saveLists(previous)) Log.w("SkysparkleDNS", "Cannot restore list metadata")
                fresh.forEach { store.defer(it.url) }
            }
            throw IOException(if (retain) "Filter refresh retained" else "Filter refresh failed")
        }
    }

    private fun ensureLoaded(store: BlocklistStore) {
        if (!loaded) load(store)
    }

    private fun load(store: BlocklistStore) {
        _enabled.value = store.enabled
        val saved = store.loadCustom()
        _custom.value = compactRules(saved)
        if (saved != _custom.value) try {
            store.saveCustom(_custom.value)
        } catch (_: IOException) {
            Log.w("SkysparkleDNS", "Cannot persist compacted rules")
        }
        _allowed.value = store.loadAllowed()
        allowedHashes = LongArray(_allowed.value.size) { DomainHash.of(_allowed.value[it]) }.sortUnique()
        _lists.value = store.loadLists()
        val custom = _custom.value
        customHashes = LongArray(custom.size) { DomainHash.of(custom[it]) }.sortUnique()
        reloadListHashes(store)
        loaded = true
        _ready.value = true
        rulesChanged()
    }

    private fun reloadListHashes(store: BlocklistStore, retainPrevious: Boolean = false): Boolean {
        var success = false
        FilterMemory.merge.begin()
        try {
            val active = _lists.value.filter { it.enabled }
            val parts = active.associate { it.url to store.loadListHashes(it.url) }
            FilterMemory.merge.sample()
            val merged = store.mergedHashes(parts)
            val slots = parts.values.sumOf { part ->
                val extra = part.conditions.limit()
                part.buffer.limit().toLong() + if (extra == 0) 0L else extra + 2L
            }
            FilterMemory.mappedBytes((slots + if (parts.size > 1) merged.limit() else 0) * 8)
            val titles = titlesFor(store.labels)
            index = FilterIndex(merged, parts, titles)
            _titles.value = titles
            damaged.value = false
            success = true
        } catch (e: IOException) {
            damaged.value = !retainPrevious
            _error.value = if (retainPrevious) "Aktualisierung fehlgeschlagen – bisherige Filter aktiv"
                else "Listenspeicher fehlerhaft – bitte Listen aktualisieren"
            Log.w("SkysparkleDNS", if (retainPrevious) "Retaining verified filter snapshot" else "Cannot merge blocklists")
        } finally {
            FilterMemory.merge.sample(finish = true)
        }
        _total.value = unionSize(listHashes, customHashes)
        rulesChanged()
        return success
    }

    private fun updateCustomHashes() {
        val custom = _custom.value
        customHashes = LongArray(custom.size) { DomainHash.of(custom[it]) }.sortUnique()
        _total.value = unionSize(listHashes, customHashes)
        rulesChanged()
    }
}

// Publish the union and the source mappings together. Log entries retain only display
// names, never the URLs, file mappings or a reference to an earlier filter generation.
private data class FilterIndex(val merged: LongBuffer, val parts: Map<String, BlocklistStore.LoadedList>, val labels: Map<String, String>) {
    private val conditional = parts.values.filter { it.conditions.limit() != 0 }
    fun hasCondition(name: String) = conditional.any { it.hasCondition(name) }
    // The merged domain index is sufficient unless a matching suffix has conditions.
    fun confirmed(name: String, type: Int, custom: LongArray) =
        isBlockedIn(name, EMPTY_SET, custom) || parts.values.any { it.blocks(name, type) }

    fun names(name: String, custom: LongArray, type: Int): List<String> = buildList {
        if (isBlockedIn(name, EMPTY_SET, custom)) add("Eigene Sperrliste")
        for ((url, part) in parts) {
            if (part.blocks(name, type)) add(labels.getValue(url))
        }
    }

    private val empty = LongArray(0)
    fun matches(name: String): List<String> = if (!isBlockedIn(name, merged, empty)) emptyList()
        else parts.filterValues { it.blocks(name, 1) }.keys.toList()
}

data class FilterDecision(val domain: String, val matches: List<String>, val exception: String?,
                          val enabled: Boolean, val available: Boolean, val temporaryUntil: Long? = null) {
    val blocked get() = available && enabled && exception == null && matches.isNotEmpty()
}

// True when the name or one of its parent domains is in either sorted hash set. Runs for every
// query, so trailing dots are skipped by index rather than trimmed off a copy of the name.
internal fun isBlockedIn(name: String, lists: LongBuffer, custom: LongArray): Boolean {
    if (lists.limit() == 0 && custom.isEmpty()) return false
    val end = nameEnd(name)
    var start = 0
    while (true) {
        val hash = DomainHash.of(name, start, end)
        if (lists.containsSorted(hash) || custom.binarySearch(hash) >= 0) return true
        val dot = name.indexOf('.', start)
        if (dot < 0 || dot >= end) return false
        start = dot + 1
    }
}

// Length of the name without trailing dots
internal fun nameEnd(name: String): Int {
    var end = name.length
    while (end > 0 && name[end - 1] == '.') end--
    return end
}

internal val EMPTY_SET: LongBuffer = LongBuffer.wrap(LongArray(0))

// Binary search by absolute index, so several threads can read the same buffer at once
internal fun LongBuffer.containsSorted(value: Long): Boolean {
    var low = 0
    var high = limit() - 1
    while (low <= high) {
        val mid = (low + high) ushr 1
        val v = get(mid)
        when {
            v < value -> low = mid + 1
            v > value -> high = mid - 1
            else -> return true
        }
    }
    return false
}

// Number of distinct entries in both sorted sets; the custom set is small
internal fun unionSize(lists: LongBuffer, custom: LongArray): Int =
    lists.limit() + custom.count { !lists.containsSorted(it) }

// Merges sorted, duplicate-free sets in one pass and hands each value to [emit] once, in order.
// Only the read positions are kept in memory, so inputs and output can be files of any size.
internal fun mergeSortedInto(parts: List<LongBuffer>, emit: (Long) -> Unit): Int {
    val sets = parts.filter { it.limit() > 0 }
    val pos = IntArray(sets.size)
    var count = 0
    while (true) {
        var min = 0L
        var found = false
        for (i in sets.indices) {
            if (pos[i] < sets[i].limit()) {
                val v = sets[i].get(pos[i])
                if (!found || v < min) {
                    min = v
                    found = true
                }
            }
        }
        if (!found) return count
        for (i in sets.indices) if (pos[i] < sets[i].limit() && sets[i].get(pos[i]) == min) pos[i]++
        emit(min)
        count++
    }
}

// In-memory variant for small sets; inputs that are not sorted yet are sorted first
internal fun mergeSorted(parts: List<LongArray>): LongArray {
    val sorted = parts.map { LongBuffer.wrap(if (it.isSortedUnique()) it else it.copyOf().sortUnique()) }
    val out = LongList()
    mergeSortedInto(sorted) { out.add(it) }
    return out.toArray()
}

private fun LongArray.isSortedUnique(): Boolean {
    for (i in 1 until size) if (this[i - 1] >= this[i]) return false
    return true
}

internal object DomainHash {
    private const val FNV_OFFSET = -3750763034362895579L // 0xcbf29ce484222325
    private const val FNV_PRIME = 1099511628211L

    // FNV-1a over the characters from [start] to [end], so parent domains are hashed without substrings
    fun of(s: String, start: Int = 0, end: Int = s.length): Long {
        var h = FNV_OFFSET
        for (i in start until end) {
            h = h xor s[i].code.toLong()
            h *= FNV_PRIME
        }
        return h
    }
}

private class LongList {
    private var data = LongArray(4096)
    var size = 0
        private set

    fun add(value: Long) {
        if (size == data.size) data = data.copyOf(size + minOf(size, 262144))
        data[size++] = value
    }

    fun containsSorted(value: Long, length: Int) = data.binarySearch(value, 0, length) >= 0
    fun toArray(): LongArray = data.copyOf(size)

    // Sorts the filled part in place and drops duplicates, without copying; returns the new size
    fun sortUnique(): Int {
        if (size < 2) return size
        java.util.Arrays.sort(data, 0, size)
        var n = 1
        for (i in 1 until size) if (data[i] != data[n - 1]) data[n++] = data[i]
        size = n
        return n
    }

    fun writeTo(out: DataOutputStream) {
        for (i in 0 until size) out.writeLong(data[i])
    }
}

// Sorts in place and drops duplicates
private fun LongArray.sortUnique(): LongArray {
    if (size < 2) return this
    sort()
    var n = 1
    for (i in 1 until size) if (this[i] != this[n - 1]) this[n++] = this[i]
    return if (n == size) this else copyOf(n)
}

internal class BlocklistStore(context: Context) {
    private val appContext = context.applicationContext
    val labels = Prefs(appContext)

    // Created on first use: switching blocking on or off, which happens on the main thread,
    // touches only the settings
    private val dir by lazy { File(appContext.filesDir, "blocklist").apply { mkdirs() } }
    private val sp = appContext.getSharedPreferences("blocklist", Context.MODE_PRIVATE)

    var enabled: Boolean
        get() = sp.getBoolean("enabled", true)
        set(value) = sp.edit { putBoolean("enabled", value) }

    fun loadAllowed(): List<String> = sp.getStringSet("allowed", emptySet()).orEmpty().sorted()

    fun saveAllowed(domains: List<String>) {
        sp.edit { putStringSet("allowed", domains.toSet()) }
    }

    fun loadCustom(): List<String> {
        val file = File(dir, "custom.txt")
        return if (file.exists()) file.readLines().map { it.trim() }.filter { it.isNotEmpty() } else emptyList()
    }

    fun saveCustom(domains: List<String>) {
        val tmp = File(dir, "custom.txt.tmp")
        tmp.writeText(domains.joinToString("\n"))
        if (!tmp.renameTo(File(dir, "custom.txt"))) throw IOException("Cannot save domains")
    }

    fun loadLists(): List<RemoteList> {
        val raw = sp.getString("lists", null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            (0 until array.length()).map {
                val o = array.getJSONObject(it)
                RemoteList(o.getString("url"), o.getInt("count"), o.getLong("updated"), o.getBoolean("enabled"), o.optBoolean("autoStart", false))
            }
        }.getOrDefault(emptyList())
    }

    fun saveLists(lists: List<RemoteList>): Boolean {
        val array = JSONArray()
        lists.forEach {
            array.put(
                JSONObject().put("url", it.url).put("count", it.count).put("updated", it.updated).put("enabled", it.enabled).put("autoStart", it.autoStart)
            )
        }
        return sp.commitChecked { putString("lists", array.toString()) }
    }

    private fun checksum(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val bytes = ByteArray(65536)
            while (true) {
                val n = input.read(bytes)
                if (n < 0) break
                digest.update(bytes, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun verified(file: File, expected: String?): LongBuffer? {
        if (!file.isFile || file.length() == 0L || file.length() % 8L != 0L) return null
        if (expected != null && checksum(file) != expected) return null
        return map(file)
    }

    data class LoadedList(val buffer: LongBuffer, val checksum: String, val conditions: LongBuffer = EMPTY_SET)

    fun loadListHashes(url: String): LoadedList {
        val file = binFile(url)
        val expected = sp.getString("sum_${hash(url)}", null)
        val current = try {
            verified(file, expected)?.let { decodeList(it, expected ?: checksum(file)) }
        } catch (_: IOException) { null }
        if (current != null) return current
        val backup = File(file.path + ".bak")
        val backupHash = sp.getString("backup_${hash(url)}", null) ?: throw IOException("Missing list")
        Blocklist.failures.value += url
        return decodeList(verified(backup, backupHash) ?: throw IOException("Invalid list"), backupHash)
    }

    // One list is used as it is; several are merged into one file, which is reused at the next
    // start as long as the switched-on lists have not changed
    fun mergedHashes(loaded: Map<String, LoadedList>): LongBuffer {
        val parts = loaded.values.map { it.buffer }
        if (parts.size < 2) {
            mergedFile.delete()
            return parts.firstOrNull() ?: EMPTY_SET
        }
        // A verified backup can have a different rule set from the primary file.
        // Cache only a union built from the exact mappings used for attribution.
        val signature = hash("v2:" + loaded.values.map { it.checksum }.sorted().joinToString(","))
        if (sp.getString(MERGED_KEY, null) == signature) verified(mergedFile, sp.getString("merged_checksum", null))?.let { return it }

        val tmp = File.createTempFile("merged_", ".tmp", dir)
        try {
            DataOutputStream(BufferedOutputStream(FileOutputStream(tmp), 64 * 1024)).use { out ->
                var written = 0
                mergeSortedInto(parts) {
                    out.writeLong(it)
                    if (++written % 65536 == 0) FilterMemory.merge.sample()
                }
            }
            if (!tmp.renameTo(mergedFile)) throw IOException("Cannot save lists")
        } finally {
            tmp.delete()
        }
        if (!sp.commitChecked {
            putString(MERGED_KEY, signature).putString("merged_checksum", checksum(mergedFile))
        }) throw IOException("Cannot save merged filter checksum")
        return map(mergedFile) ?: throw IOException("Cannot read merged list")
    }

    // The mapping stays valid after the file is replaced or deleted, so readers are never cut off
    private fun map(file: File): LongBuffer? {
        if (!file.exists()) return null
        return runCatching {
            FileInputStream(file).use { stream ->
                val channel = stream.channel
                val bytes = channel.size() / 8 * 8
                if (bytes == 0L) EMPTY_SET else channel.map(FileChannel.MapMode.READ_ONLY, 0, bytes).asLongBuffer()
            }
        }.getOrNull()
    }

    fun deleteListFile(url: String) {
        File(binFile(url).path + ".bak").delete()
        sp.edit { remove("sum_${hash(url)}").remove("backup_${hash(url)}") }
        binFile(url).delete()
        sp.edit { remove(etagKey(url)).remove(modifiedKey(url)) }
    }

    // With the list already on disk the server is asked for a changed one only, so updating
    // a list that did not change costs a few hundred bytes instead of megabytes
    fun retryAfter(url: String) = sp.getLong("retry_${hash(url)}", 0L)
    fun defer(url: String) {
        sp.edit { putLong("retry_${hash(url)}", System.currentTimeMillis() + 1800000L) }
    }

    fun download(url: String, previous: RemoteList? = null, guard: TransferGuard = TransferGuard(), progress: (Int) -> Unit): RemoteList {
        val builder = runCatching { Request.Builder().url(FilterFiles.source(url)) }.getOrElse { throw IOException("Invalid URL") }
        val address = builder.build().url
        if (!address.isHttps || address.username.isNotEmpty() || address.password.isNotEmpty()) throw IOException("HTTPS required")
        val known = sp.getString("sum_${hash(url)}", null)
        val valid = sp.getBoolean("parsedV3_${hash(url)}", false) && previous != null && known != null && verified(binFile(url), known) != null
        if (valid) {
            sp.getString(etagKey(url), null)?.let { builder.header("If-None-Match", it) }
            sp.getString(modifiedKey(url), null)?.let { builder.header("If-Modified-Since", it) }
        }

        val call = client.newCall(builder.build())
        return guard.run(appContext, call) {
            call.execute().use { response ->
                if (response.code == 304 && valid) return@use previous.copy(updated = System.currentTimeMillis())
                if (response.code != 200) throw IOException("HTTP ${response.code}")
                val body = response.body
                if (body.contentType()?.subtype in setOf("html", "xhtml+xml")) throw IOException("HTML response")
                val item = readList(url, body.source(), guard, previous?.count ?: 0, progress)
                sp.edit {
                    putBoolean("parsedV3_${hash(url)}", true)
                    putOrRemove(etagKey(url), response.header("ETag"))
                    putOrRemove(modifiedKey(url), response.header("Last-Modified"))
                }
                item
            }
        }.also { sp.edit { remove("retry_${hash(url)}") } }
    }

    fun readList(url: String, source: BufferedSource, guard: TransferGuard, previousCount: Int = 0, progress: (Int) -> Unit): RemoteList {
        val parsed = LongList()
        val conditions = DnsConditions()
        BlocklistParser.readRules(url, source, conditions) { domain ->
            // Far above the largest common lists; keeps a wrong URL from exhausting memory
            if (parsed.size >= MAX_LIST_DOMAINS) throw IOException("List too large")
            parsed.add(DomainHash.of(domain))
            if (parsed.size % 8192 == 0) {
                FilterMemory.transfer.sample()
                guard.checkActive()
                progress(parsed.size)
            }
        }
        // Sorted inside the download buffer: a list with millions of entries is never copied
        FilterMemory.transfer.sample()
        val plain = parsed.sortUnique()
        conditions.addCandidates({ parsed.containsSorted(it, plain) }) {
            if (parsed.size >= MAX_LIST_DOMAINS) throw IOException("List too large")
            parsed.add(it)
        }
        val count = if (parsed.size == plain) plain else parsed.sortUnique()
        if (count == 0) throw IOException("No domains found")
        if (!acceptableListSize(previousCount, count)) throw IOException("List shrink")
        guard.checkActive()
        write(url, parsed, conditions)
        return RemoteList(url, count, System.currentTimeMillis())
    }

    private fun write(url: String, data: LongList, conditions: DnsConditions) {
        val tmp = File.createTempFile("list_", ".tmp", dir)
        try {
            DataOutputStream(BufferedOutputStream(FileOutputStream(tmp), 64 * 1024)).use { out ->
                conditions.write(out, data.size)
                data.writeTo(out)
            }
            val file = binFile(url)
            val sum = checksum(tmp)
            val key = hash(url)
            val old = sp.getString("sum_$key", null)
            if (verified(file, old) != null) {
                if (old == sum) return
                val backup = File(file.path + ".bak")
                val staged = File(file.path + ".stage")
                file.copyTo(staged, overwrite = true)
                if (!staged.renameTo(backup)) throw IOException("Cannot save backup")
                if (!sp.commitChecked { putString("backup_$key", old ?: checksum(backup)) })
                    throw IOException("Cannot save backup checksum")
            }
            if (!tmp.renameTo(file)) throw IOException("Cannot save list")
            if (!sp.commitChecked { putString("sum_$key", sum) })
                throw IOException("Cannot save filter checksum")
        } finally {
            tmp.delete()
        }
    }

    // Keep validators specific to the endpoint, including when a legacy file keeps its old key.
    private fun validatorId(url: String) =
        if (FilterFiles.source(url) == url) hash(url) else hash(url + "|" + FilterFiles.source(url))
    private fun etagKey(url: String) = "etag_${validatorId(url)}"
    private fun modifiedKey(url: String) = "modified_${validatorId(url)}"

    private fun SharedPreferences.Editor.putOrRemove(key: String, value: String?) =
        if (value == null) remove(key) else putString(key, value)

    private fun binFile(url: String) = File(dir, "list_${hash(url)}.bin")
    private val mergedFile get() = File(dir, "merged.bin")

    private fun hash(url: String) = MessageDigest.getInstance("SHA-256").digest(url.toByteArray())
        .take(8).joinToString("") { "%02x".format(it) }

    companion object {
        const val MAX_LIST_DOMAINS = 4_000_000

        private const val MERGED_KEY = "merged"

    }

    private val client by lazy {
        Http.client.newBuilder()
            .dns(ListDns(appContext))
            .proxy(java.net.Proxy.NO_PROXY)
            .followSslRedirects(false)
            .callTimeout(3, TimeUnit.MINUTES)
            .readTimeout(60, TimeUnit.SECONDS)
            .build()
    }
}

// Understands hosts files, plain domain lists, AdBlock rules (||domain^) and dnsmasq / unbound syntax
internal fun acceptableListSize(previous: Int, current: Int) =
    current > 0 && current.toLong() * 4 >= previous.toLong() * 3

object BlocklistParser {
    private val tld = Regex("[a-z]{2,63}")

    internal fun readDomains(url: String, source: BufferedSource, emit: (String) -> Unit) =
        readRules(url, source, null, emit)

    internal fun readRules(url: String, source: BufferedSource, conditions: DnsConditions?, emit: (String) -> Unit) {
        val preview = source.peek().use {
            it.request(512)
            it.readUtf8(minOf(it.buffer.size, 512L)).trimStart { c -> c.isWhitespace() || c == '\uFEFF' }
        }
        if (preview.startsWith("<!doctype html", true) || preview.startsWith("<html", true))
            throw IOException("HTML response")
        if (url == FilterFiles.ADGUARD || url !in FilterFiles.presets.values) {
            if (conditions == null) return readWithExceptions(source, url == FilterFiles.ADGUARD, emit)
            return readLimitedLines(source) { raw ->
                val line = raw.trim().removePrefix("\uFEFF")
                if (line.startsWith("||") || line.startsWith("@@||")) conditions.parse(line, emit)
                else if (url != FilterFiles.ADGUARD && '$' !in line.substringBefore('#')) parseRecords(line, emit)
            }
        }
        readLimitedLines(source) { raw ->
            if (url == FilterFiles.SPAM_TLDS) {
                val rule = raw.trim()
                if (!rule.startsWith("||") || !rule.endsWith('^')) return@readLimitedLines
                val suffix = rule.substring(2, rule.lastIndex)
                if (tld.matches(suffix) || normalize(suffix) == suffix) emit(suffix)
            } else if ('$' !in raw.substringBefore('#')) {
                parseRecords(raw, emit)
            }
        }
    }

    // Conservative domain-only projection for callers without a question type.
    // Exceptions may follow their rules. Buffer only simple DNS rules, scoped to this feed.
    // The merged hash table cannot express holes, so omit overlapping parent blocks too.
    private fun readWithExceptions(source: BufferedSource, adGuard: Boolean, emit: (String) -> Unit) {
        val rules = okio.Buffer()
        val exceptions = HashSet<String>()
        val parents = HashSet<String>()
        fun addRule(domain: String) {
            rules.writeUtf8(domain).writeByte(10)
            if (rules.size > 24L * 1024 * 1024) throw IOException("Too many rules")
        }
        readLimitedLines(source) { raw ->
            val line = raw.trim().removePrefix("\uFEFF")
            val rule = if (line.endsWith("^\$important")) line.removeSuffix("\$important") else line
            val exception = rule.startsWith("@@||")
            // Browser-only qualifiers, paths and regexes cannot be applied at DNS level.
            if ('$' in rule.substringBefore('#')) return@readLimitedLines
            val domain = if (exception || rule.startsWith("||")) {
                if (!rule.endsWith('^')) return@readLimitedLines
                val host = rule.substring(if (exception) 4 else 2, rule.lastIndex).lowercase()
                if (normalize(host) != host) return@readLimitedLines
                host
            } else {
                if (adGuard) return@readLimitedLines
                parseRecords(rule, ::addRule)
                return@readLimitedLines
            }
            if (exception) {
                exceptions.add(domain)
                var parent = domain.substringAfter('.', "")
                while ('.' in parent) {
                    parents.add(parent)
                    parent = parent.substringAfter('.')
                }
                if (exceptions.size + parents.size > 20000) throw IOException("Too many exceptions")
            } else addRule(domain)
        }
        while (!rules.exhausted()) {
            val domain = rules.readUtf8LineStrict()
            if (domain in parents) continue
            var suffix = domain
            while ('.' in suffix && suffix !in exceptions) suffix = suffix.substringAfter('.')
            if (suffix !in exceptions) emit(domain)
        }
    }

    /** A list larger than this is refused; the biggest common lists are well below it. */
    const val MAX_LIST_BYTES = 256L * 1024 * 1024

    /** Longer lines (no blocklist entry is that long) are skipped, not read into memory. */
    const val MAX_LINE_BYTES = 4096L

    /**
     * Reads [source] line by line within [MAX_LIST_BYTES] in total and [MAX_LINE_BYTES] per
     * line, so a wrong URL (a binary file, a page with no line breaks) cannot fill the memory.
     */
    fun readLimitedLines(source: BufferedSource, onLine: (String) -> Unit) {
        var total = 0L
        fun consumed(bytes: Long) {
            total += bytes
            if (total > MAX_LIST_BYTES) throw IOException("List too large")
        }
        while (true) {
            val newline = source.indexOf('\n'.code.toByte(), 0, MAX_LINE_BYTES + 1)
            when {
                newline >= 0 -> {
                    onLine(source.readUtf8(newline))
                    source.skip(1)
                    consumed(newline + 1)
                }
                source.exhausted() -> return
                source.request(MAX_LINE_BYTES + 1) -> {
                    // Overlong line: drop it piece by piece up to its end
                    while (true) {
                        // Only what is already buffered: the next line may start right after the break
                        val end = source.buffer.indexOf('\n'.code.toByte())
                        if (end >= 0) {
                            source.skip(end + 1)
                            consumed(end + 1)
                            break
                        }
                        val chunk = source.buffer.size
                        if (chunk == 0L) return
                        source.skip(chunk)
                        consumed(chunk)
                        if (!source.request(1)) return
                    }
                }
                else -> {
                    // Last line without a line break
                    val rest = source.buffer.size
                    onLine(source.readUtf8())
                    consumed(rest)
                    return
                }
            }
        }
    }

    private val WHITESPACE = Regex("\\s+")
    private val IGNORED = setOf(
        "localhost", "localhost.localdomain", "local", "broadcasthost",
        "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
        "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
    )
    private val DNSMASQ = listOf("address=/", "server=/", "local=/")

    private val sinkholes = setOf("0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1")
    private val blockedZones = setOf("always_nxdomain", "always_nodata", "always_null", "always_refuse", "refuse", "deny", "always_deny")

    private fun hostRecord(value: String): String? {
        val name = value.lowercase().trimEnd('.')
        return name.takeIf { it !in IGNORED && isValidDomain(it) && !looksLikeIp(it) }
    }

    private fun parseRecords(raw: String, emit: (String) -> Unit) {
        val line = raw.trim().removePrefix("\uFEFF")
        if (line.isEmpty() || line[0] in "#![") return
        if (DNSMASQ.any { line.startsWith(it) }) {
            // A server address forwards DNS. Only empty local zones and explicit
            // sinkhole addresses represent blocks. Preserve the special /# target.
            val spec = line.substringAfter("=/").takeWhile { !it.isWhitespace() }
            if ('/' !in spec) return
            val target = spec.substringAfterLast('/')
            if (target.isNotEmpty() && !(line.startsWith("address=/") && (target == "#" || target in sinkholes))) return
            spec.substringBeforeLast('/').split('/').forEach { hostRecord(it)?.let(emit) }
            return
        }
        if (line.startsWith("local-zone:")) {
            val fields = line.substringAfter(':').substringBefore('#').trim().split(WHITESPACE)
            if (fields.size != 2 || fields[1] !in blockedZones) return
            hostRecord(fields[0].removeSurrounding("\""))?.let(emit)
            return
        }
        if (line.first().isDigit() || line.first() == ':') {
            val fields = line.substringBefore('#').trim().split(WHITESPACE)
            if (fields.size > 1 && looksLikeIp(fields.first())) {
                if (fields.first() in sinkholes) {
                    for (i in 1 until fields.size) hostRecord(fields[i])?.let(emit)
                }
                return
            }
        }
        parseSingle(line)?.let(emit)
    }

    fun parseLine(raw: String): String? {
        var first: String? = null
        parseRecords(raw) { if (first == null) first = it }
        return first
    }

    private fun parseSingle(line: String): String? {
        // Fast path for AdBlock-style lists such as HaGeZi: ||domain^
        if (line.startsWith("||")) {
            val end = line.indexOfAny(charArrayOf('^', '$', '/'), 2)
            // ||example.com/ads/ blocks one path in a browser; as DNS it would block the whole site
            if (end >= 0 && line[end] == '/' && hasPath(line.substring(end))) return null
            return normalize(if (end >= 0) line.substring(2, end) else line.substring(2))
        }
        if (line.startsWith("@@") || "##" in line || "#@#" in line || "#?#" in line) return null

        val candidate = line.substringBefore('#').trim()
        if (candidate.any { it.isWhitespace() }) return null
        if (candidate.lowercase() in IGNORED) return null
        // A URL with a path (|http://example.com/x|) stands for one page, not for the domain
        val afterScheme = candidate.substringAfter("://")
        val slash = afterScheme.indexOf('/')
        if (slash >= 0 && hasPath(afterScheme.substring(slash))) return null
        return normalize(candidate)
    }

    // "/", "/^" or "/|" only end the host; anything longer is a path
    private fun hasPath(fromSlash: String): Boolean =
        fromSlash.trimEnd('^', '|').length > 1

    fun normalize(input: String): String? {
        var s = input.trim().lowercase()
        s = s.substringAfter("://")
        s = s.substringBefore('/').substringBefore(':')
        s = s.removePrefix("||").removeSuffix("^").removePrefix("*.").removePrefix(".").trimEnd('.')
        return s.takeIf { isValidDomain(it) && !looksLikeIp(it) }
    }

    private fun isValidDomain(s: String): Boolean {
        if (s.isEmpty() || s.length > 253 || s[0] == '.' || s[0] == '-' || s.last() == '.') return false
        var hasDot = false
        var prev = ' '
        for (c in s) {
            val ok = c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_' || c == '.'
            if (!ok) return false
            if (c == '.') {
                if (prev == '.') return false
                hasDot = true
            }
            prev = c
        }
        return hasDot
    }

    private fun looksLikeIp(s: String): Boolean =
        ':' in s || s.all { it.isDigit() || it == '.' }
}
