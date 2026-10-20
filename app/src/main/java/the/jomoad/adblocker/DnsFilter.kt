package the.jomoad.adblocker

import android.content.Context
import the.jomoad.adblocker.data.BlocklistRepository
import java.nio.ByteBuffer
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

object Dns {
    /** Returns the queried name and the offset where the question section ends. */
    fun parseQuestion(dns: ByteArray): Pair<String, Int>? {
        if (dns.size < 17) return null
        var p = 12
        val sb = StringBuilder()
        while (true) {
            if (p >= dns.size) return null
            val len = dns[p].toInt() and 0xFF
            p++
            if (len == 0) break
            if ((len and 0xC0) != 0 || p + len > dns.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(dns, p, len, Charsets.US_ASCII))
            p += len
        }
        if (p + 4 > dns.size) return null
        return sb.toString() to (p + 4)
    }

    /** Builds an NXDOMAIN reply for the given query. */
    fun nxdomain(query: ByteArray, questionEnd: Int): ByteArray {
        val r = query.copyOfRange(0, questionEnd)
        r[2] = (query[2].toInt() or 0x80).toByte() // QR = response, keeps opcode and RD
        r[3] = 0x83.toByte()                       // RA + RCODE 3 (name error)
        for (i in 6..11) r[i] = 0                  // no answer, authority or extra records
        return r
    }
}

object Ip {
    class UdpPacket(val src: ByteArray, val dst: ByteArray, val srcPort: Int, val payload: ByteArray)

    /** Returns the packet if it is an IPv4 UDP packet to port 53, otherwise null. */
    fun parseDnsQuery(buf: ByteArray, n: Int): UdpPacket? {
        if (n < 28 || (buf[0].toInt() shr 4) != 4 || buf[9].toInt() != 17) return null
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || n < ihl + 8 || port(buf, ihl + 2) != 53) return null
        return UdpPacket(
            src = buf.copyOfRange(12, 16),
            dst = buf.copyOfRange(16, 20),
            srcPort = port(buf, ihl),
            payload = buf.copyOfRange(ihl + 8, n)
        )
    }

    private fun port(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun checksum(a: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        var i = off
        while (i < off + len) {
            sum += ((a[i].toInt() and 0xFF) shl 8) or (a[i + 1].toInt() and 0xFF)
            i += 2
        }
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }

    /** Wraps a payload in an IPv4 + UDP packet. */
    fun buildUdp(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val total = 28 + payload.size
        val b = ByteBuffer.allocate(total)
        b.put(0x45.toByte())
        b.put(0.toByte())
        b.putShort(total.toShort())
        b.putShort(0)
        b.putShort(0x4000.toShort())
        b.put(64.toByte())
        b.put(17.toByte())
        b.putShort(0)
        b.put(src)
        b.put(dst)
        val arr = b.array()
        val c = checksum(arr, 0, 20)
        arr[10] = (c shr 8).toByte()
        arr[11] = c.toByte()
        b.putShort(srcPort.toShort())
        b.putShort(dstPort.toShort())
        b.putShort((8 + payload.size).toShort())
        b.putShort(0) // UDP checksum is optional over IPv4
        b.put(payload)
        return arr
    }
}
