package the.jomoad.adblocker

import android.os.SystemClock

/**
 * Remembers upstream replies until their TTL runs out, so repeated lookups skip the network.
 * Cached replies are handed out with the asker's ID and the remaining TTL.
 * [now] is a monotonic clock in milliseconds.
 */
class DnsCache(private val now: () -> Long = SystemClock::elapsedRealtime) {

    private class Entry(val reply: ByteArray, val ttlOffsets: IntArray, val expires: Long)

    private val map = object : LinkedHashMap<String, Entry>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Entry>) = size > MAX_ENTRIES
    }

    fun get(key: String, query: ByteArray, questionEnd: Int): ByteArray? {
        val e = synchronized(map) { map[key] } ?: return null
        val left = ((e.expires - now()) / 1000).toInt()
        if (left <= 0) {
            synchronized(map) { map.remove(key) }
            return null
        }
        val r = e.reply.copyOf()
        r[0] = query[0]
        r[1] = query[1]
        System.arraycopy(query, 12, r, 12, questionEnd - 12) // keep the asker's letter case
        for (off in e.ttlOffsets) Dns.putInt(r, off, left)
        return r
    }

    fun put(key: String, query: ByteArray, questionEnd: Int, reply: ByteArray) {
        if (reply.size < questionEnd) return
        val rcode = reply[3].toInt() and 0x0F
        val truncated = (reply[2].toInt() and 0x02) != 0
        if (truncated || (rcode != 0 && rcode != 3)) return // don't keep failures or partial answers
        // Only cache replies to exactly this question
        for (i in 12 until questionEnd) {
            if (reply[i].toInt().toChar().lowercaseChar() != query[i].toInt().toChar().lowercaseChar()) return
        }
        val (offsets, ttl) = Dns.ttls(reply) ?: return
        if (ttl <= 0) return
        val expires = now() + minOf(ttl, MAX_TTL) * 1000L
        synchronized(map) { map[key] = Entry(reply, offsets, expires) }
    }

    fun clear() = synchronized(map) { map.clear() }

    companion object {
        private const val MAX_ENTRIES = 2000
        private const val MAX_TTL = 3600
    }
}
