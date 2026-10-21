package the.jomoad.adblocker

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import the.jomoad.adblocker.TestDns.u16
import the.jomoad.adblocker.TestDns.u32

class DnsTest {

    @Test
    fun parsesQuestion() {
        val q = TestDns.query("ads.Example.com")
        val (name, end) = Dns.parseQuestion(q)!!
        assertEquals("ads.Example.com", name)
        assertEquals(q.size, end)
    }

    @Test
    fun rejectsMalformedQuestions() {
        assertNull(Dns.parseQuestion(ByteArray(12)))
        val q = TestDns.query("example.com")
        assertNull(Dns.parseQuestion(q.copyOf(q.size - 2))) // cut off in type/class
        q[12] = 0xC0.toByte() // compression pointer in a question
        assertNull(Dns.parseQuestion(q))
    }

    @Test
    fun nxdomainKeepsIdAndQuestion() {
        val q = TestDns.query("ads.example.com", ednsSize = 1232)
        val end = Dns.parseQuestion(q)!!.second
        val r = Dns.nxdomain(q, end)
        assertEquals(end, r.size)
        assertEquals(0x1234, u16(r, 0))
        assertEquals(0x8183, u16(r, 2)) // QR, RD, RA, NXDOMAIN
        for (i in 6..11) assertEquals(0, r[i].toInt())
    }

    @Test
    fun nullAddressAnswersAandAAAA() {
        for ((type, len) in listOf(1 to 4, 28 to 16)) {
            val q = TestDns.query("ads.example.com", type = type)
            val end = Dns.parseQuestion(q)!!.second
            val r = Dns.nullAddress(q, end)
            assertEquals(1, u16(r, 6))
            assertEquals(type, u16(r, end + 2))
            assertEquals(60, u32(r, end + 6))
            assertEquals(len, u16(r, end + 10))
            assertEquals(end + 12 + len, r.size)
            assertTrue(r.copyOfRange(end + 12, r.size).all { it.toInt() == 0 })
        }
        val q = TestDns.query("ads.example.com", type = 16) // TXT: empty answer
        val end = Dns.parseQuestion(q)!!.second
        assertEquals(0, u16(Dns.nullAddress(q, end), 6))
    }

    @Test
    fun servfail() {
        val q = TestDns.query("example.com")
        val r = Dns.servfail(q, q.size)
        assertEquals(0x8182, u16(r, 2))
    }

    @Test
    fun findsTtls() {
        val q = TestDns.query("example.com")
        val r = TestDns.reply(q, 300, byteArrayOf(1, 2, 3, 4), byteArrayOf(5, 6, 7, 8))
        val (offsets, min) = Dns.ttls(r)!!
        assertEquals(2, offsets.size)
        assertEquals(300, min)
        assertEquals(300, u32(r, offsets[0]))
        assertNull(Dns.ttls(r.copyOf(r.size - 3)))
    }

    @Test
    fun readsEdnsSize() {
        assertEquals(512, maxUdp(TestDns.query("example.com")))
        assertEquals(1232, maxUdp(TestDns.query("example.com", ednsSize = 1232)))
        assertEquals(512, maxUdp(TestDns.query("example.com", ednsSize = 100))) // never below 512
    }

    @Test
    fun fitTruncatesOversizedReplies() {
        val q = TestDns.query("example.com")
        val end = Dns.parseQuestion(q)!!.second
        val small = TestDns.reply(q, 60, byteArrayOf(1, 2, 3, 4))
        assertSame(small, Dns.fit(q, end, small, 512))

        val big = TestDns.reply(q, 60, *Array(100) { byteArrayOf(1, 2, 3, it.toByte()) })
        assertFalse(Dns.isTruncated(big))
        val cut = Dns.fit(q, end, big, 512)
        assertTrue(Dns.isTruncated(cut))
        assertEquals(end, cut.size)
        assertEquals(0, u16(cut, 6))
        assertArrayEquals(q.copyOfRange(12, end), cut.copyOfRange(12, end))
    }

    private fun maxUdp(q: ByteArray) = Dns.maxUdpSize(q, Dns.parseQuestion(q)!!.second)
}
