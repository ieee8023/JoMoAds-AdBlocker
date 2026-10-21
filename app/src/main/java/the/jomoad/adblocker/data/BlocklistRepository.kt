package the.jomoad.adblocker.data

import android.content.Context
import the.jomoad.adblocker.ActiveBlocklist
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.time.LocalDate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Process-wide store for blocklist settings, downloads and blocked-request stats.
 * All state lives in thread-safe maps; the UI only ever sees immutable snapshots.
 *
 * Stats cover the last [KEEP_DAYS] days. They're kept in [StatsDb] by day and totalled in
 * memory; new counts are written in batches.
 */
object BlocklistRepository {

    private const val PREFS_NAME = "adblock_prefs"
    private const val KEY_CONFIGS_JSON = "configs_json"
    private const val KEY_ALLOWED_JSON = "allowed_json"
    // All-time stats from version 1.1 and earlier, replaced by StatsDb
    private const val KEY_ENTRY_COUNTS_JSON = "entry_counts_json"
    private const val KEY_DOMAIN_APPS_JSON = "domain_apps_json"
    private const val BASE_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/"

    private class Source(
        val id: String,
        val name: String,
        val description: String,
        val category: String,
        val file: String,
        val enabledByDefault: Boolean = false
    )

    /** [etag] and [modified]: the server's validators for the downloaded file, to skip unchanged lists. */
    private data class ListState(
        val isEnabled: Boolean,
        val lastSynced: Long,
        val domainCount: Int,
        val etag: String? = null,
        val modified: String? = null
    )

    private val sources = listOf(
        Source("light", "Multi Light", "Basic ads, trackers and telemetry.", "General", "light.txt"),
        Source("multi", "Multi Normal", "All-round ads, trackers, phishing and malware.", "General", "multi.txt"),
        Source("pro", "Multi Pro", "Recommended. Solid ad blocking with few false positives.", "General", "pro.txt", true),
        Source("pro_plus", "Multi Pro++", "Aggressive. May break some sites.", "General", "pro.plus.txt"),
        Source("ultimate", "Multi Ultimate", "Strictest privacy. Expect some breakage.", "General", "ultimate.txt"),
        Source("tif", "Threat Intelligence", "Malware, phishing, scams and C2 servers.", "Security", "tif.txt", true),
        Source("fake", "Fake / Scam", "Fake shops, subscription traps and scams.", "Security", "fake.txt", true),
        Source("popupads", "Pop-up Ads", "Malicious pop-up ad networks.", "Security", "popupads.txt"),
        Source("doh_vpn", "DNS Bypass", "Stops apps from bypassing this blocker with their own DNS.", "Security", "doh-vpn-proxy-bypass.txt"),
        Source("gambling", "Gambling", "Casinos and betting sites.", "Content", "gambling.txt"),
        Source("porn", "Adult", "Adult and NSFW sites.", "Content", "porn.txt"),
        Source("anti_piracy", "Piracy", "Sites distributing pirated content.", "Content", "anti.piracy.txt")
    )

    /** Recorded when Android couldn't say which app sent a query. */
    const val UNKNOWN_APP = "?"

    /** Days of blocked-request stats to keep, including today. */
    const val KEEP_DAYS = 3

    private lateinit var appContext: Context
    @Volatile
    private var initialized = false
    private val states = ConcurrentHashMap<String, ListState>()
    private val listBlocked = ConcurrentHashMap<String, AtomicLong>()
    private val domainBlocked = ConcurrentHashMap<String, AtomicLong>()
    /** Domain -> app (package or system name) -> times that app's lookup was blocked. */
    private val domainApps = ConcurrentHashMap<String, ConcurrentHashMap<String, AtomicLong>>()
    private val syncing: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val failed: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val allowed: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val syncExecutor = Executors.newSingleThreadExecutor()
    private val saveExecutor = Executors.newSingleThreadScheduledExecutor()
    private val saveScheduled = AtomicBoolean(false)
    private val flushScheduled = AtomicBoolean(false)
    private val whitespace = Regex("\\s+")

    private lateinit var stats: StatsDb
    /** Guards the pending counts, and the in-memory totals while they're rebuilt. */
    private val pendingLock = Any()
    /** Counts not yet written to [stats], by (day, domain, app) and (day, list). */
    private var pendingDomains = HashMap<Triple<Long, String, String>, Long>()
    private var pendingLists = HashMap<Pair<Long, String>, Long>()
    /** The day the totals were last trimmed for. Only used on [saveExecutor] after init. */
    private var statsDay = 0L

    private fun init(context: Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            appContext = context.applicationContext
            val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

            val saved = try {
                JSONArray(prefs.getString(KEY_CONFIGS_JSON, null) ?: "[]")
            } catch (_: Exception) {
                JSONArray()
            }
            val byId = (0 until saved.length())
                .mapNotNull { saved.optJSONObject(it) }
                .associateBy { it.optString("id") }
            for (s in sources) {
                val o = byId[s.id]
                states[s.id] = ListState(
                    isEnabled = o?.optBoolean("isEnabled", s.enabledByDefault) ?: s.enabledByDefault,
                    lastSynced = o?.optLong("lastSynced") ?: 0L,
                    domainCount = o?.optInt("domainCount") ?: 0,
                    etag = o?.optString("etag")?.ifEmpty { null },
                    modified = o?.optString("modified")?.ifEmpty { null }
                )
                listBlocked[s.id] = AtomicLong()
            }
            // Old all-time stats grew without limit; start over with the rolling window
            if (prefs.contains(KEY_ENTRY_COUNTS_JSON) || prefs.contains(KEY_DOMAIN_APPS_JSON)) {
                prefs.edit().remove(KEY_ENTRY_COUNTS_JSON).remove(KEY_DOMAIN_APPS_JSON).apply()
            }

            stats = StatsDb(appContext)
            statsDay = today()
            try {
                stats.prune(statsDay - KEEP_DAYS + 1)
                loadTotals()
            } catch (_: Exception) {
            }
            saveExecutor.scheduleWithFixedDelay({ rollOver() }, 1, 1, TimeUnit.HOURS)

            try {
                val json = JSONArray(prefs.getString(KEY_ALLOWED_JSON, null) ?: "[]")
                for (i in 0 until json.length()) allowed.add(json.getString(i))
            } catch (_: Exception) {
            }
            initialized = true
        }
    }

    // ---- Lists ----

    fun configs(context: Context): List<BlocklistConfig> {
        init(context)
        return sources.map { s ->
            val st = states.getValue(s.id)
            BlocklistConfig(
                id = s.id,
                name = s.name,
                description = s.description,
                category = s.category,
                isEnabled = st.isEnabled,
                lastSynced = st.lastSynced,
                domainCount = st.domainCount,
                blockedCount = listBlocked[s.id]?.get() ?: 0L,
                isSyncing = s.id in syncing,
                syncFailed = s.id in failed
            )
        }
    }

    fun enabledIds(context: Context): List<String> {
        init(context)
        return sources.map { it.id }.filter { states[it]?.isEnabled == true }
    }

    fun listFile(context: Context, id: String): File =
        File(File(context.filesDir, "blocklists"), "$id.txt")

    fun setEnabled(context: Context, id: String, enabled: Boolean) {
        init(context)
        states.computeIfPresent(id) { _, st -> st.copy(isEnabled = enabled) }
        scheduleSave()
        if (enabled && !listFile(appContext, id).exists()) {
            sync(context, listOf(id)) // reloads when done
        } else {
            ActiveBlocklist.reloadIfActive(appContext)
        }
    }

    val isSyncing: Boolean get() = syncing.isNotEmpty()

    fun syncEnabled(context: Context): Future<*>? = sync(context, enabledIds(context))

    /** Downloads the given lists one at a time in the background, then reloads the filter once. */
    fun sync(context: Context, ids: List<String>): Future<*>? {
        init(context)
        val toSync = ids.filter { syncing.add(it) }
        if (toSync.isEmpty()) return null
        return syncExecutor.submit {
            for (id in toSync) download(id)
            ActiveBlocklist.reloadIfActive(appContext)
        }
    }

    private fun download(id: String) {
        val source = sources.first { it.id == id }
        val file = listFile(appContext, id)
        val tmp = File(file.path + ".tmp")
        try {
            file.parentFile?.mkdirs()
            val old = states.getValue(id)
            val conn = URL(BASE_URL + source.file).openConnection() as HttpURLConnection
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            if (file.exists()) {
                // Ask the server to answer 304 Not Modified if the list hasn't changed
                old.etag?.let { conn.setRequestProperty("If-None-Match", it) }
                old.modified?.let { conn.setRequestProperty("If-Modified-Since", it) }
            }
            val etag: String?
            val modified: String?
            try {
                if (conn.responseCode == HttpURLConnection.HTTP_NOT_MODIFIED && file.exists()) {
                    states.computeIfPresent(id) { _, st -> st.copy(lastSynced = System.currentTimeMillis()) }
                    failed.remove(id)
                    scheduleSave()
                    return
                }
                if (conn.responseCode != 200) throw IOException("HTTP ${conn.responseCode}")
                etag = conn.getHeaderField("ETag")
                modified = conn.getHeaderField("Last-Modified")
                conn.inputStream.use { input -> tmp.outputStream().use { input.copyTo(it) } }
            } finally {
                conn.disconnect()
            }
            val count = tmp.useLines { lines -> lines.count { parseDomain(it) != null } }
            if (count == 0) throw IOException("List is empty")
            if (!tmp.renameTo(file)) throw IOException("Could not save list")
            states.computeIfPresent(id) { _, st ->
                st.copy(lastSynced = System.currentTimeMillis(), domainCount = count, etag = etag, modified = modified)
            }
            failed.remove(id)
            scheduleSave()
        } catch (_: Exception) {
            failed.add(id)
            tmp.delete()
        } finally {
            syncing.remove(id)
        }
    }

    /** Extracts the domain from a hosts, plain or AdBlock-style (`||domain^`) line. */
    fun parseDomain(raw: String): String? {
        val line = raw.substringBefore('#').substringBefore('!').trim().lowercase()
        if (line.isEmpty() || line.startsWith("@@") || line.startsWith("[")) return null
        val cleaned = line.removePrefix("||")
        val parts = cleaned.split(whitespace)
        val host = if (parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1")) parts[1] else parts[0]
        val domain = host.trimEnd('^').trimEnd('.')
        if (!domain.contains('.') || domain == "localhost") return null
        return if (domain.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' || it == '_' }) domain else null
    }

    // ---- Allowed domains ----

    /** True if the user unblocked this domain or one of its parent domains. */
    fun isAllowed(context: Context, domain: String): Boolean {
        init(context)
        if (allowed.isEmpty()) return false
        var d = domain.lowercase().trimEnd('.')
        while (true) {
            if (d in allowed) return true
            val i = d.indexOf('.')
            if (i < 0) return false
            d = d.substring(i + 1)
        }
    }

    /** Stops blocking this domain (and its subdomains) and drops it from the blocked stats. */
    fun allow(context: Context, domain: String) {
        init(context)
        val d = domain.lowercase().trimEnd('.')
        allowed.add(d)
        synchronized(pendingLock) {
            domainBlocked.remove(d)
            domainApps.remove(d)
            pendingDomains.keys.removeAll { it.second == d }
        }
        saveExecutor.execute { safely { stats.deleteDomain(d) } }
        scheduleSave()
    }

    fun disallow(context: Context, domain: String) {
        init(context)
        allowed.remove(domain.lowercase().trimEnd('.'))
        scheduleSave()
    }

    // ---- Blocked request stats ----

    /** [app] is the app that asked, if known. */
    fun recordBlocked(context: Context, domain: String, listIds: List<String>, app: String?) {
        init(context)
        val d = domain.lowercase().trimEnd('.')
        val day = today()
        synchronized(pendingLock) {
            for (id in listIds) {
                listBlocked[id]?.incrementAndGet()
                pendingLists.merge(day to id, 1L, Long::plus)
            }
            domainBlocked.computeIfAbsent(d) { AtomicLong() }.incrementAndGet()
            if (app != null) {
                domainApps.computeIfAbsent(d) { ConcurrentHashMap() }.computeIfAbsent(app) { AtomicLong() }.incrementAndGet()
            }
            pendingDomains.merge(Triple(day, d, app.orEmpty()), 1L, Long::plus)
        }
        scheduleFlush()
    }

    /** Apps that looked up this domain while it was blocked, most frequent first. */
    fun appsFor(context: Context, domain: String): List<Pair<String, Long>> {
        init(context)
        return domainApps[domain.lowercase().trimEnd('.')].orEmpty()
            .map { it.key to it.value.get() }
            .sortedByDescending { it.second }
    }

    /** Blocked domains by count, followed by the domains the user unblocked. */
    fun blockedEntries(context: Context): List<BlockedEntry> {
        init(context)
        val blocked = domainBlocked.filterKeys { it !in allowed }
            .map { (domain, count) ->
                val apps = domainApps[domain].orEmpty().entries.sortedByDescending { it.value.get() }.map { it.key }
                BlockedEntry(domain, count.get(), apps = apps)
            }
            .sortedWith(compareByDescending<BlockedEntry> { it.count }.thenBy { it.domain })
        return blocked + allowed.sorted().map { BlockedEntry(it, 0, allowed = true) }
    }

    fun clearStats(context: Context) {
        init(context)
        synchronized(pendingLock) {
            pendingDomains.clear()
            pendingLists.clear()
            domainBlocked.clear()
            domainApps.clear()
            listBlocked.values.forEach { it.set(0) }
        }
        saveExecutor.execute { safely { stats.clear() } }
    }

    private fun today() = LocalDate.now().toEpochDay()

    /** Rebuilds the in-memory totals from [stats]. Call with [pendingLock] held, or during init. */
    private fun loadTotals() {
        domainBlocked.clear()
        domainApps.clear()
        listBlocked.values.forEach { it.set(0) }
        for (r in stats.domainTotals()) {
            domainBlocked.computeIfAbsent(r.domain) { AtomicLong() }.addAndGet(r.count)
            if (r.app.isNotEmpty()) {
                domainApps.computeIfAbsent(r.domain) { ConcurrentHashMap() }.computeIfAbsent(r.app) { AtomicLong() }.addAndGet(r.count)
            }
        }
        for ((id, count) in stats.listTotals()) listBlocked[id]?.set(count)
    }

    // ---- Persistence ----

    private fun scheduleSave() {
        if (saveScheduled.compareAndSet(false, true)) {
            saveExecutor.schedule({
                saveScheduled.set(false)
                save()
            }, 1, TimeUnit.SECONDS)
        }
    }

    private fun scheduleFlush() {
        if (flushScheduled.compareAndSet(false, true)) {
            saveExecutor.schedule({
                flushScheduled.set(false)
                flushStats()
                rollOver()
            }, 5, TimeUnit.SECONDS)
        }
    }

    /** Writes the pending counts to [stats]. */
    private fun flushStats() {
        val domains: Map<Triple<Long, String, String>, Long>
        val lists: Map<Pair<Long, String>, Long>
        synchronized(pendingLock) {
            domains = pendingDomains
            lists = pendingLists
            pendingDomains = HashMap()
            pendingLists = HashMap()
        }
        if (domains.isEmpty() && lists.isEmpty()) return
        val rows = domains.map { (k, n) -> StatsDb.Row(k.first, k.second, k.third, n) }
        safely { stats.add(rows, lists) }
    }

    /** On a new day, drops the oldest day from the stats and the totals. */
    private fun rollOver() {
        val today = today()
        if (today == statsDay) return
        statsDay = today
        flushStats()
        synchronized(pendingLock) {
            safely {
                stats.prune(today - KEEP_DAYS + 1)
                loadTotals()
            }
            // Counts recorded while the totals were rebuilt are still pending: add them back
            for ((k, n) in pendingDomains) {
                domainBlocked.computeIfAbsent(k.second) { AtomicLong() }.addAndGet(n)
                if (k.third.isNotEmpty()) {
                    domainApps.computeIfAbsent(k.second) { ConcurrentHashMap() }.computeIfAbsent(k.third) { AtomicLong() }.addAndGet(n)
                }
            }
            for ((k, n) in pendingLists) listBlocked[k.second]?.addAndGet(n)
        }
    }

    /** Stats are best effort: a full disk or damaged database shouldn't take the blocker down. */
    private inline fun safely(block: () -> Unit) {
        try {
            block()
        } catch (_: Exception) {
        }
    }

    private fun save() {
        val lists = JSONArray()
        for (s in sources) {
            val st = states[s.id] ?: continue
            lists.put(JSONObject().apply {
                put("id", s.id)
                put("isEnabled", st.isEnabled)
                put("lastSynced", st.lastSynced)
                put("domainCount", st.domainCount)
                st.etag?.let { put("etag", it) }
                st.modified?.let { put("modified", it) }
            })
        }

        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_CONFIGS_JSON, lists.toString())
            .putString(KEY_ALLOWED_JSON, JSONArray(allowed.sorted()).toString())
            .apply()
    }
}
