package the.jomoad.adblocker

import java.nio.ByteBuffer

object Dns {
    private const val TYPE_A = 1
    private const val TYPE_AAAA = 28
    private const val TYPE_OPT = 41
    private const val BLOCKED_TTL = 60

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

    /** Cache key for a query: name, type and class. */
    fun cacheKey(query: ByteArray, name: String, questionEnd: Int): String =
        "${name.lowercase().trimEnd('.')}/${u16(query, questionEnd - 4)}/${u16(query, questionEnd - 2)}"

    /** Builds an NXDOMAIN reply for the given query. */
    fun nxdomain(query: ByteArray, questionEnd: Int): ByteArray {
        val r = query.copyOfRange(0, questionEnd)
        r[2] = (query[2].toInt() or 0x80).toByte() // QR = response, keeps opcode and RD
        r[3] = 0x83.toByte()                       // RA + RCODE 3 (name error)
        for (i in 6..11) r[i] = 0                  // no answer, authority or extra records
        return r
    }

    /** Builds a SERVFAIL reply, so the asker fails fast instead of waiting for its timeout. */
    fun servfail(query: ByteArray, questionEnd: Int): ByteArray {
        val r = query.copyOfRange(0, questionEnd)
        r[2] = (query[2].toInt() or 0x80).toByte()
        r[3] = 0x82.toByte() // RA + RCODE 2 (server failure)
        for (i in 6..11) r[i] = 0
        return r
    }

    fun isTruncated(reply: ByteArray): Boolean = reply.size >= 4 && (reply[2].toInt() and 0x02) != 0

    /**
     * The largest UDP reply the asker accepts: the size in its EDNS0 (OPT) record, or 512 without
     * one. Never less than 512.
     */
    fun maxUdpSize(query: ByteArray, questionEnd: Int): Int {
        if (query.size < 12) return 512
        val records = u16(query, 6) + u16(query, 8) + u16(query, 10)
        var p = questionEnd
        repeat(records) {
            p = skipName(query, p)
            if (p + 10 > query.size) return 512
            if (u16(query, p) == TYPE_OPT) return maxOf(512, u16(query, p + 2))
            p += 10 + u16(query, p + 8)
        }
        return 512
    }

    /**
     * Returns [reply] if it fits in [maxSize], otherwise an empty reply with the truncated (TC)
     * flag, which tells the asker to retry over TCP.
     */
    fun fit(query: ByteArray, questionEnd: Int, reply: ByteArray, maxSize: Int): ByteArray {
        if (reply.size <= maxSize) return reply
        val r = query.copyOfRange(0, questionEnd)
        r[2] = (query[2].toInt() or 0x82).toByte() // QR + TC
        r[3] = reply[3]
        for (i in 6..11) r[i] = 0
        return r
    }

    /** Answers A with 0.0.0.0 and AAAA with ::. Other types get an empty, successful reply. */
    fun nullAddress(query: ByteArray, questionEnd: Int): ByteArray {
        val rdLength = when (u16(query, questionEnd - 4)) {
            TYPE_A -> 4
            TYPE_AAAA -> 16
            else -> 0
        }
        val r = query.copyOf(questionEnd + if (rdLength > 0) 12 + rdLength else 0)
        r[2] = (query[2].toInt() or 0x80).toByte() // QR = response, keeps opcode and RD
        r[3] = 0x80.toByte()                       // RA + RCODE 0
        for (i in 6..11) r[i] = 0
        if (rdLength > 0) {
            r[7] = 1 // one answer
            val p = questionEnd
            r[p] = 0xC0.toByte()
            r[p + 1] = 12                                  // name: pointer to the question
            System.arraycopy(query, questionEnd - 4, r, p + 2, 4) // same type and class
            putInt(r, p + 6, BLOCKED_TTL)
            r[p + 11] = rdLength.toByte()                  // rdata stays all zeros
        }
        return r
    }

    /**
     * Finds every TTL in a reply. Returns their offsets and the smallest TTL, or null if the
     * reply can't be parsed. Replies without records get a short default TTL.
     */
    fun ttls(dns: ByteArray): Pair<IntArray, Int>? {
        if (dns.size < 12) return null
        val questions = u16(dns, 4)
        val records = u16(dns, 6) + u16(dns, 8) + u16(dns, 10)
        var p = 12
        repeat(questions) {
            p = skipName(dns, p) + 4
            if (p > dns.size) return null
        }
        val offsets = ArrayList<Int>()
        var min = Int.MAX_VALUE
        repeat(records) {
            p = skipName(dns, p)
            if (p + 10 > dns.size) return null
            if (u16(dns, p) != TYPE_OPT) {
                offsets.add(p + 4)
                min = minOf(min, getInt(dns, p + 4).coerceAtLeast(0))
            }
            p += 10 + u16(dns, p + 8)
            if (p > dns.size) return null
        }
        return offsets.toIntArray() to if (offsets.isEmpty()) 30 else min
    }

    fun putInt(b: ByteArray, off: Int, v: Int) {
        b[off] = (v ushr 24).toByte()
        b[off + 1] = (v ushr 16).toByte()
        b[off + 2] = (v ushr 8).toByte()
        b[off + 3] = v.toByte()
    }

    private fun getInt(b: ByteArray, off: Int): Int =
        (u16(b, off) shl 16) or u16(b, off + 2)

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    /** Returns the offset just past the (possibly compressed) name at [start]. */
    private fun skipName(b: ByteArray, start: Int): Int {
        var p = start
        while (p < b.size) {
            val len = b[p].toInt() and 0xFF
            if (len == 0) return p + 1
            if ((len and 0xC0) == 0xC0) return p + 2
            p += 1 + len
        }
        return Int.MAX_VALUE / 2 // past the end: callers' bounds checks fail
    }
}

object Ip {
    class UdpPacket(val src: ByteArray, val dst: ByteArray, val srcPort: Int, val payload: ByteArray)

    /** Returns the packet if it is an IPv4 or IPv6 UDP packet to port 53, otherwise null. */
    fun parseDnsQuery(buf: ByteArray, n: Int): UdpPacket? = when ((buf[0].toInt() and 0xFF) shr 4) {
        4 -> parse4(buf, n)
        6 -> parse6(buf, n)
        else -> null
    }

    private fun parse4(buf: ByteArray, n: Int): UdpPacket? {
        if (n < 28 || buf[9].toInt() != 17) return null
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || n < ihl + 8 || port(buf, ihl + 2) != 53) return null
        return UdpPacket(
            src = buf.copyOfRange(12, 16),
            dst = buf.copyOfRange(16, 20),
            srcPort = port(buf, ihl),
            payload = buf.copyOfRange(ihl + 8, n)
        )
    }

    /** IPv6 without extension headers, which DNS queries don't use. */
    private fun parse6(buf: ByteArray, n: Int): UdpPacket? {
        if (n < 48 || buf[6].toInt() != 17 || port(buf, 42) != 53) return null
        return UdpPacket(
            src = buf.copyOfRange(8, 24),
            dst = buf.copyOfRange(24, 40),
            srcPort = port(buf, 40),
            payload = buf.copyOfRange(48, n)
        )
    }

    private fun port(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun sum(a: ByteArray, off: Int, len: Int): Long {
        var sum = 0L
        var i = off
        while (i + 1 < off + len) {
            sum += ((a[i].toInt() and 0xFF) shl 8) or (a[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < off + len) sum += (a[i].toInt() and 0xFF) shl 8 // odd length: pad with a zero byte
        return sum
    }

    private fun fold(s: Long): Int {
        var sum = s
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    /** Wraps a payload in an IPv4 or IPv6 (matching the address size) + UDP packet. */
    fun buildUdp(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray =
        if (src.size == 16) buildUdp6(src, dst, srcPort, dstPort, payload)
        else buildUdp4(src, dst, srcPort, dstPort, payload)

    private fun buildUdp4(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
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
        val c = fold(sum(arr, 0, 20))
        arr[10] = (c shr 8).toByte()
        arr[11] = c.toByte()
        b.putShort(srcPort.toShort())
        b.putShort(dstPort.toShort())
        b.putShort((8 + payload.size).toShort())
        b.putShort(0) // UDP checksum is optional over IPv4
        b.put(payload)
        return arr
    }

    private fun buildUdp6(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val udpLength = 8 + payload.size
        val b = ByteBuffer.allocate(40 + udpLength)
        b.putInt(0x60000000)
        b.putShort(udpLength.toShort())
        b.put(17.toByte())
        b.put(64.toByte())
        b.put(src)
        b.put(dst)
        b.putShort(srcPort.toShort())
        b.putShort(dstPort.toShort())
        b.putShort(udpLength.toShort())
        b.putShort(0)
        b.put(payload)
        val arr = b.array()
        // UDP checksum is required over IPv6; it covers a pseudo-header of addresses, length and protocol
        var c = fold(sum(arr, 8, 32) + udpLength + 17 + sum(arr, 40, udpLength))
        if (c == 0) c = 0xFFFF
        arr[46] = (c shr 8).toByte()
        arr[47] = c.toByte()
        return arr
    }
}
