package the.jomoad.adblocker

import android.content.Context
import the.jomoad.adblocker.data.BlocklistRepository
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** The blocklist the VPN is filtering with. Loaded off the main thread; null while not running. */
object ActiveBlocklist {
    @Volatile
    var current: LoadedBlocklist? = null
        private set

    @Volatile
    var loadError: String? = null
        private set

    private val loader = Executors.newSingleThreadExecutor()
    private val queued = AtomicBoolean(false)

    /** Rebuilds the blocklist. Calls made while a rebuild is already queued are merged into it. */
    fun reload(context: Context) {
        val app = context.applicationContext
        if (!queued.compareAndSet(false, true)) return
        loader.execute {
            queued.set(false)
            try {
                val loaded = LoadedBlocklist.load(app)
                if (AdBlockVpnService.running) current = loaded
                loadError = null
            } catch (e: Throwable) {
                loadError = "Couldn't load blocklists (${e.javaClass.simpleName})"
            }
        }
    }

    fun reloadIfActive(context: Context) {
        if (AdBlockVpnService.running) reload(context)
    }

    fun clear() {
        current = null
    }
}

/**
 * Memory-compact blocklist: domains are stored as 64-bit hashes in an open-addressing table,
 * each with a bitmask of the lists that contain it. A HashMap<String, List<String>> of the
 * ~2M+ entries from the larger lists exceeds the app heap and crashes with OutOfMemoryError.
 */
class LoadedBlocklist private constructor(
    private val listIds: List<String>,
    private var keys: LongArray,
    private var masks: IntArray,
    private var size: Int
) {
    val totalDomains: Int get() = size

    /** Returns the IDs of the lists that block this domain (or a parent domain), or null if not blocked. */
    fun findBlockingLists(domain: String): List<String>? {
        var d = domain.lowercase().trimEnd('.')
        while (true) {
            val mask = lookup(hash(d))
            if (mask != 0) {
                return listIds.filterIndexed { i, _ -> (mask and (1 shl i)) != 0 }
            }
            val i = d.indexOf('.')
            if (i < 0) return null
            d = d.substring(i + 1)
        }
    }

    private fun lookup(h: Long): Int {
        val m = keys.size - 1
        var i = slot(h, m)
        while (true) {
            val k = keys[i]
            if (k == 0L) return 0
            if (k == h) return masks[i]
            i = (i + 1) and m
        }
    }

    private fun add(h: Long, bit: Int) {
        if ((size + 1) * 10 > keys.size * 7) grow()
        val m = keys.size - 1
        var i = slot(h, m)
        while (true) {
            val k = keys[i]
            if (k == 0L) {
                keys[i] = h
                masks[i] = bit
                size++
                return
            }
            if (k == h) {
                masks[i] = masks[i] or bit
                return
            }
            i = (i + 1) and m
        }
    }

    private fun grow() {
        val oldKeys = keys
        val oldMasks = masks
        keys = LongArray(oldKeys.size * 2)
        masks = IntArray(oldKeys.size * 2)
        val m = keys.size - 1
        for (j in oldKeys.indices) {
            val k = oldKeys[j]
            if (k == 0L) continue
            var i = slot(k, m)
            while (keys[i] != 0L) i = (i + 1) and m
            keys[i] = k
            masks[i] = oldMasks[j]
        }
    }

    companion object {
        private fun slot(h: Long, mask: Int): Int = ((h xor (h ushr 32)).toInt()) and mask

        private fun hash(s: String): Long {
            var h = -0x340d631b7bdddcdbL // FNV-1a 64-bit offset basis
            for (c in s) {
                h = (h xor c.code.toLong()) * 0x100000001b3L
            }
            h = h xor (h ushr 29)
            h *= -0x61c8864680b583ebL
            h = h xor (h ushr 32)
            return if (h == 0L) 1L else h
        }

        fun load(context: Context): LoadedBlocklist {
            val ids = ArrayList<String>()
            val result = LoadedBlocklist(ids, LongArray(1 shl 20), IntArray(1 shl 20), 0)

            for (id in BlocklistRepository.enabledIds(context)) {
                val file = BlocklistRepository.listFile(context, id)
                if (!file.exists() || file.length() == 0L) continue
                val bit = 1 shl ids.size
                ids.add(id)
                file.useLines { lines ->
                    for (line in lines) {
                        val domain = BlocklistRepository.parseDomain(line)
                        if (domain != null) result.add(hash(domain), bit)
                    }
                }
            }

            if (ids.isEmpty()) {
                // Nothing downloaded yet: fall back to the bundled starter list
                ids.add(STARTER_LIST_ID)
                context.assets.open("blocklist.txt").bufferedReader().useLines { lines ->
                    for (line in lines) {
                        val domain = BlocklistRepository.parseDomain(line)
                        if (domain != null) result.add(hash(domain), 1)
                    }
                }
            }
            return result
        }

        const val STARTER_LIST_ID = "starter"
    }
}

