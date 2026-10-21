package the.jomoad.adblocker

import android.content.Context
import the.jomoad.adblocker.data.BlocklistRepository
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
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
                // Keep filtering with what we have: the previous lists, or else the built-in one
                loadError = "Couldn't load blocklists (${e.javaClass.simpleName})"
                if (AdBlockVpnService.running && current == null) {
                    current = try {
                        LoadedBlocklist.starter(app)
                    } catch (_: Throwable) {
                        null
                    }
                }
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
 *
 * The built table is also saved to a binary file, so starting the VPN doesn't have to parse
 * the lists again, which would leave a few seconds where nothing is blocked.
 */
class LoadedBlocklist private constructor(
    private val listIds: MutableList<String>,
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

    /** Adds a list's domains (hosts, plain or AdBlock-style lines). At most 32 lists. */
    internal fun addList(id: String, lines: Sequence<String>) {
        val bit = 1 shl listIds.size
        listIds.add(id)
        for (line in lines) {
            val domain = BlocklistRepository.parseDomain(line)
            if (domain != null) add(hash(domain), bit)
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

        private const val CACHE_MAGIC = 0x4a4d4f42 // "JMOB"
        private const val CACHE_VERSION = 1
        const val STARTER_LIST_ID = "starter"

        internal fun empty(capacity: Int = 1 shl 20) =
            LoadedBlocklist(ArrayList(), LongArray(capacity), IntArray(capacity), 0)

        /** The enabled, downloaded lists, from the saved table if it's up to date. */
        fun load(context: Context): LoadedBlocklist {
            val files = BlocklistRepository.enabledIds(context)
                .map { it to BlocklistRepository.listFile(context, it) }
                .filter { (_, f) -> f.exists() && f.length() > 0L }
            // Nothing downloaded yet: fall back to the bundled starter list
            if (files.isEmpty()) return starter(context)

            val signature = files.joinToString("\n") { (id, f) -> "$id:${f.length()}:${f.lastModified()}" }
            val cache = File(context.filesDir, "blocklist.bin")
            try {
                readCache(cache, signature)?.let { return it }
            } catch (_: Exception) {
                // Damaged or old format: rebuild below
            }
            val result = empty()
            for ((id, f) in files) f.useLines { result.addList(id, it) }
            try {
                writeCache(cache, signature, result)
            } catch (_: Exception) {
                cache.delete()
            }
            return result
        }

        fun starter(context: Context): LoadedBlocklist = empty(1 shl 10).apply {
            context.assets.open("blocklist.txt").bufferedReader().useLines { addList(STARTER_LIST_ID, it) }
        }

        /**
         * Saves the table as [header length][header][keys][masks]. The header holds the format
         * version, [signature] (which identifies the list files it was built from) and the list IDs.
         */
        internal fun writeCache(file: File, signature: String, b: LoadedBlocklist) {
            val header = ByteArrayOutputStream()
            DataOutputStream(header).use { out ->
                out.writeInt(CACHE_MAGIC)
                out.writeInt(CACHE_VERSION)
                out.writeUTF(signature)
                out.writeInt(b.listIds.size)
                for (id in b.listIds) out.writeUTF(id)
                out.writeInt(b.size)
            }
            val tmp = File(file.path + ".tmp")
            RandomAccessFile(tmp, "rw").use { raf ->
                raf.setLength(0)
                val ch = raf.channel
                val buf = ByteBuffer.allocate(1 shl 16)
                buf.putInt(header.size()).put(header.toByteArray())
                fun flushIfFull(need: Int) {
                    if (buf.remaining() < need) {
                        buf.flip()
                        while (buf.hasRemaining()) ch.write(buf)
                        buf.clear()
                    }
                }
                for (k in b.keys) if (k != 0L) {
                    flushIfFull(8)
                    buf.putLong(k)
                }
                for (i in b.keys.indices) if (b.keys[i] != 0L) {
                    flushIfFull(4)
                    buf.putInt(b.masks[i])
                }
                buf.flip()
                while (buf.hasRemaining()) ch.write(buf)
            }
            if (!tmp.renameTo(file)) {
                tmp.delete()
                throw java.io.IOException("Could not save the blocklist table")
            }
        }

        /** The saved table, or null if there is none or it was built from other list files. */
        internal fun readCache(file: File, signature: String): LoadedBlocklist? {
            if (!file.exists()) return null
            RandomAccessFile(file, "r").use { raf ->
                val header = ByteArray(raf.readInt())
                raf.readFully(header)
                val ids = ArrayList<String>()
                val size: Int
                DataInputStream(header.inputStream()).use { input ->
                    if (input.readInt() != CACHE_MAGIC || input.readInt() != CACHE_VERSION) return null
                    if (input.readUTF() != signature) return null
                    repeat(input.readInt()) { ids.add(input.readUTF()) }
                    size = input.readInt()
                }
                val start = 4L + header.size
                if (raf.length() != start + size * 12L) return null
                val map = raf.channel.map(FileChannel.MapMode.READ_ONLY, start, size * 12L)
                val keys = LongArray(size).also { map.asLongBuffer().get(it) }
                map.position(size * 8)
                val masks = IntArray(size).also { map.asIntBuffer().get(it) }

                // Same load factor as add(), so the table doesn't have to grow
                var capacity = 1 shl 10
                while (size * 10L > capacity * 7L) capacity = capacity shl 1
                val result = LoadedBlocklist(ids, LongArray(capacity), IntArray(capacity), 0)
                for (i in 0 until size) result.add(keys[i], masks[i])
                return result
            }
        }
    }
}
