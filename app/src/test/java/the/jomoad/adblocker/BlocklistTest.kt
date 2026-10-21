package the.jomoad.adblocker

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import the.jomoad.adblocker.data.BlocklistRepository

class BlocklistTest {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun parsesListFormats() {
        val p = BlocklistRepository::parseDomain
        assertEquals("ads.example.com", p("||ads.example.com^"))
        assertEquals("ads.example.com", p("0.0.0.0 ads.example.com"))
        assertEquals("ads.example.com", p("127.0.0.1\tAds.Example.com # comment"))
        assertEquals("ads.example.com", p("ads.example.com."))
        assertNull(p("# comment"))
        assertNull(p("! adblock comment"))
        assertNull(p("[Adblock Plus]"))
        assertNull(p("@@||allowed.example.com^"))
        assertNull(p("localhost"))
        assertNull(p("0.0.0.0 localhost"))
        assertNull(p("nodot"))
        assertNull(p("bad*char.example.com"))
        assertNull(p(""))
    }

    @Test
    fun matchesSubdomainsAndReportsLists() {
        val b = LoadedBlocklist.empty(16) // small, so it has to grow
        b.addList("a", sequenceOf("||example.com^", "||tracker.net^"))
        b.addList("b", sequenceOf("0.0.0.0 tracker.net") + (1..1000).map { "d$it.org" })
        assertEquals(1002, b.totalDomains)
        assertEquals(listOf("a"), b.findBlockingLists("ads.Example.COM."))
        assertEquals(listOf("a"), b.findBlockingLists("example.com"))
        assertEquals(listOf("a", "b"), b.findBlockingLists("x.tracker.net"))
        assertEquals(listOf("b"), b.findBlockingLists("d500.org"))
        assertNull(b.findBlockingLists("notexample.com"))
        assertNull(b.findBlockingLists("com"))
    }

    @Test
    fun savedTableRoundTrips() {
        val b = LoadedBlocklist.empty()
        b.addList("a", (1..5000).asSequence().map { "a$it.com" })
        b.addList("b", sequenceOf("a1.com", "b.net"))
        val file = tmp.newFile()
        LoadedBlocklist.writeCache(file, "sig", b)

        val loaded = LoadedBlocklist.readCache(file, "sig")!!
        assertEquals(b.totalDomains, loaded.totalDomains)
        assertEquals(listOf("a", "b"), loaded.findBlockingLists("x.a1.com"))
        assertEquals(listOf("a"), loaded.findBlockingLists("a4999.com"))
        assertEquals(listOf("b"), loaded.findBlockingLists("b.net"))
        assertNull(loaded.findBlockingLists("c.net"))

        assertNull(LoadedBlocklist.readCache(file, "other lists"))
    }

    @Test
    fun rejectsDamagedTable() {
        val b = LoadedBlocklist.empty()
        b.addList("a", sequenceOf("a.com", "b.com"))
        val file = tmp.newFile()
        LoadedBlocklist.writeCache(file, "sig", b)
        file.writeBytes(file.readBytes().copyOf(file.length().toInt() - 1))
        assertNull(LoadedBlocklist.readCache(file, "sig"))
    }
}
