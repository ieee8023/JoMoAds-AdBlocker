package the.jomoad.adblocker

import java.io.ByteArrayOutputStream

/** Builds DNS messages for tests. */
object TestDns {

    fun query(name: String, type: Int = 1, id: Int = 0x1234, ednsSize: Int? = null): ByteArray {
        val out = ByteArrayOutputStream()
        out.u16(id)
        out.u16(0x0100) // RD
        out.u16(1)
        out.u16(0)
        out.u16(0)
        out.u16(if (ednsSize != null) 1 else 0)
        for (label in name.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray())
        }
        out.write(0)
        out.u16(type)
        out.u16(1)
        if (ednsSize != null) {
            out.write(0)    // root name
            out.u16(41)     // OPT
            out.u16(ednsSize)
            out.u32(0)
            out.u16(0)
        }
        return out.toByteArray()
    }

    /** A reply to [query] with one A record per address, each with [ttl]. */
    fun reply(query: ByteArray, ttl: Int, vararg addresses: ByteArray, flags: Int = 0x8180): ByteArray {
        val end = Dns.parseQuestion(query)!!.second
        val out = ByteArrayOutputStream()
        out.write(query, 0, 2)
        out.u16(flags)
        out.u16(1)
        out.u16(addresses.size)
        out.u16(0)
        out.u16(0)
        out.write(query, 12, end - 12)
        for (a in addresses) {
            out.u16(0xC00C)
            out.u16(1)
            out.u16(1)
            out.u32(ttl)
            out.u16(a.size)
            out.write(a)
        }
        return out.toByteArray()
    }

    fun u16(b: ByteArray, off: Int) = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    fun u32(b: ByteArray, off: Int) = (u16(b, off) shl 16) or u16(b, off + 2)

    private fun ByteArrayOutputStream.u16(v: Int) {
        write(v ushr 8)
        write(v and 0xFF)
    }

    private fun ByteArrayOutputStream.u32(v: Int) {
        u16(v ushr 16)
        u16(v and 0xFFFF)
    }
}
