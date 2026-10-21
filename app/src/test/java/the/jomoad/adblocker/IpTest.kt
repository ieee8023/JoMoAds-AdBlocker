package the.jomoad.adblocker

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import the.jomoad.adblocker.TestDns.u16
import java.net.InetAddress

class IpTest {

    private val v4a = InetAddress.getByName("10.0.0.2").address
    private val v4b = InetAddress.getByName("10.0.0.1").address
    private val v6a = InetAddress.getByName("fd00:6a6f:6d6f::2").address
    private val v6b = InetAddress.getByName("fd00:6a6f:6d6f::1").address

    @Test
    fun ipv4RoundTrip() {
        val payload = TestDns.query("example.com")
        val p = Ip.buildUdp(v4a, v4b, 40000, 53, payload)
        assertEquals(0, onesComplement(p, 0, 20)) // header checksum is valid
        val parsed = Ip.parseDnsQuery(p, p.size)!!
        assertArrayEquals(v4a, parsed.src)
        assertArrayEquals(v4b, parsed.dst)
        assertEquals(40000, parsed.srcPort)
        assertArrayEquals(payload, parsed.payload)
    }

    @Test
    fun ipv6RoundTripWithChecksum() {
        val payload = TestDns.query("example.com", ednsSize = 4096)
        val p = Ip.buildUdp(v6a, v6b, 40000, 53, payload)
        // Checksum over pseudo-header + UDP must come out to zero
        val udpLength = p.size - 40
        val pseudo = sum(p, 8, 32) + udpLength + 17 + sum(p, 40, udpLength)
        assertEquals(0, fold(pseudo))
        val parsed = Ip.parseDnsQuery(p, p.size)!!
        assertArrayEquals(v6a, parsed.src)
        assertArrayEquals(payload, parsed.payload)
    }

    @Test
    fun ignoresOtherPortsAndProtocols() {
        val p = Ip.buildUdp(v4a, v4b, 40000, 443, ByteArray(20))
        assertNull(Ip.parseDnsQuery(p, p.size))
        val q = Ip.buildUdp(v4a, v4b, 40000, 53, ByteArray(20))
        q[9] = 6 // TCP
        assertNull(Ip.parseDnsQuery(q, q.size))
        val r = Ip.buildUdp(v6a, v6b, 40000, 853, ByteArray(20))
        assertNull(Ip.parseDnsQuery(r, r.size))
        assertNotNull(Ip.parseDnsQuery(Ip.buildUdp(v6a, v6b, 1, 53, ByteArray(20)), 68))
    }

    private fun sum(b: ByteArray, off: Int, len: Int): Long {
        var s = 0L
        var i = off
        while (i + 1 < off + len) {
            s += u16(b, i)
            i += 2
        }
        if (i < off + len) s += (b[i].toInt() and 0xFF) shl 8
        return s
    }

    private fun fold(s: Long): Int {
        var x = s
        while (x shr 16 != 0L) x = (x and 0xFFFF) + (x shr 16)
        return x.inv().toInt() and 0xFFFF
    }

    private fun onesComplement(b: ByteArray, off: Int, len: Int) = fold(sum(b, off, len))
}
