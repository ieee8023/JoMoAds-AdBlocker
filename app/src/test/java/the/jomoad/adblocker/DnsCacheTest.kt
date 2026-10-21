package the.jomoad.adblocker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import the.jomoad.adblocker.TestDns.u16
import the.jomoad.adblocker.TestDns.u32

class DnsCacheTest {

    private var clock = 1_000_000L
    private val cache = DnsCache { clock }

    @Test
    fun servesWithAskersIdAndRemainingTtl() {
        val q = TestDns.query("example.com", id = 1)
        val end = q.size
        val key = Dns.cacheKey(q, "example.com", end)
        cache.put(key, q, end, TestDns.reply(q, 300, byteArrayOf(1, 2, 3, 4)))

        clock += 100_000
        val q2 = TestDns.query("EXAMPLE.com", id = 2)
        val r = cache.get(key, q2, end)!!
        assertEquals(2, u16(r, 0))
        assertEquals('E'.code, r[13].toInt()) // asker's letter case
        assertEquals(200, u32(r, end + 6))
    }

    @Test
    fun expires() {
        val q = TestDns.query("example.com")
        val key = Dns.cacheKey(q, "example.com", q.size)
        cache.put(key, q, q.size, TestDns.reply(q, 10, byteArrayOf(1, 2, 3, 4)))
        clock += 9_000
        assertNotNull(cache.get(key, q, q.size))
        clock += 1_000
        assertNull(cache.get(key, q, q.size))
    }

    @Test
    fun skipsFailuresAndTruncatedReplies() {
        val q = TestDns.query("example.com")
        val key = Dns.cacheKey(q, "example.com", q.size)
        cache.put(key, q, q.size, TestDns.reply(q, 300, byteArrayOf(1, 2, 3, 4), flags = 0x8182)) // SERVFAIL
        assertNull(cache.get(key, q, q.size))
        cache.put(key, q, q.size, TestDns.reply(q, 300, byteArrayOf(1, 2, 3, 4), flags = 0x8380)) // TC
        assertNull(cache.get(key, q, q.size))
    }

    @Test
    fun skipsRepliesToOtherQuestions() {
        val q = TestDns.query("example.com")
        val other = TestDns.query("example.org")
        val key = Dns.cacheKey(q, "example.com", q.size)
        cache.put(key, q, q.size, TestDns.reply(other, 300, byteArrayOf(1, 2, 3, 4)))
        assertNull(cache.get(key, q, q.size))
    }
}
