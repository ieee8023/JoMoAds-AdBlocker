package the.jomoad.adblocker.data

import android.content.Context
import the.jomoad.adblocker.ActiveBlocklist
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Process-wide store for blocklist settings, downloads and blocked-request stats.
 * All state lives in thread-safe maps; the UI only ever sees immutable snapshots.
 */
object BlocklistRepository {

    private const val PREFS_NAME = "adblock_prefs"
    private const val KEY_CONFIGS_JSON = "configs_json"
    private const val KEY_ENTRY_COUNTS_JSON = "entry_counts_json"
    private const val BASE_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/"

    private class Source(
        val id: String,
        val name: String,
        val description: String,
        val category: String,
        val file: String,
        val enabledByDefault: Boolean = false
    )

    private class ListState(val isEnabled: Boolean, val lastSynced: Long, val domainCount: Int)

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

    private lateinit var appContext: Context
    @Volatile
    private var initialized = false
    private val states = ConcurrentHashMap<String, ListState>()
    private val listBlocked = ConcurrentHashMap<String, AtomicLong>()
    private val domainBlocked = ConcurrentHashMap<String, AtomicLong>()
    private val syncing: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val failed: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val syncExecutor = Executors.newSingleThreadExecutor()
    private val saveExecutor = Executors.newSingleThreadScheduledExecutor()
    private val saveScheduled = AtomicBoolean(false)
    private val whitespace = Regex("\\s+")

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
                    domainCount = o?.optInt("domainCount") ?: 0
                )
                listBlocked[s.id] = AtomicLong(o?.optLong("blockedCount") ?: 0L)
            }

            try {
                val json = JSONObject(prefs.getString(KEY_ENTRY_COUNTS_JSON, null) ?: "{}")
                for (key in json.keys()) domainBlocked[key] = AtomicLong(json.optLong(key))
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
        states.computeIfPresent(id) { _, st -> ListState(enabled, st.lastSynced, st.domainCount) }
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
            val conn = URL(BASE_URL + source.file).openConnection() as HttpURLConnection
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            try {
                if (conn.responseCode != 200) throw IOException("HTTP ${conn.responseCode}")
                conn.inputStream.use { input -> tmp.outputStream().use { input.copyTo(it) } }
            } finally {
                conn.disconnect()
            }
            val count = tmp.useLines { lines -> lines.count { parseDomain(it) != null } }
            if (count == 0) throw IOException("List is empty")
            if (!tmp.renameTo(file)) throw IOException("Could not save list")
            states.computeIfPresent(id) { _, st -> ListState(st.isEnabled, System.currentTimeMillis(), count) }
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

    // ---- Blocked request stats ----

    fun recordBlocked(context: Context, domain: String, listIds: List<String>) {
        init(context)
        for (id in listIds) listBlocked[id]?.incrementAndGet()
        domainBlocked.computeIfAbsent(domain.lowercase().trimEnd('.')) { AtomicLong() }.incrementAndGet()
        scheduleSave()
    }

    fun blockedEntries(context: Context): List<BlockedEntry> {
        init(context)
        return domainBlocked.map { BlockedEntry(it.key, it.value.get()) }
            .sortedWith(compareByDescending<BlockedEntry> { it.count }.thenBy { it.domain })
    }

    fun clearStats(context: Context) {
        init(context)
        domainBlocked.clear()
        listBlocked.values.forEach { it.set(0) }
        scheduleSave()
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

    private fun save() {
        val lists = JSONArray()
        for (s in sources) {
            val st = states[s.id] ?: continue
            lists.put(JSONObject().apply {
                put("id", s.id)
                put("isEnabled", st.isEnabled)
                put("lastSynced", st.lastSynced)
                put("domainCount", st.domainCount)
                put("blockedCount", listBlocked[s.id]?.get() ?: 0L)
            })
        }
        val entries = JSONObject()
        for ((domain, count) in domainBlocked) entries.put(domain, count.get())

        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_CONFIGS_JSON, lists.toString())
            .putString(KEY_ENTRY_COUNTS_JSON, entries.toString())
            .apply()
    }
}
