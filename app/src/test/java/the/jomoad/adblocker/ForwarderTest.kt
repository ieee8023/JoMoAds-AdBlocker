package the.jomoad.adblocker

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketException

/** Runs [Forwarder] against fake DNS servers on localhost. */
class ForwarderTest {

    private val localhost = InetAddress.getLoopbackAddress()
    private val closeables = ArrayList<AutoCloseable>()

    @After
    fun tearDown() = closeables.forEach { it.close() }

    private fun forwarder(vararg ports: Int) =
        Forwarder({ ports.map { UpstreamDns.Server(localhost, null, it) } }) {}

    /** A server that receives queries and never answers. */
    private fun silentServer(): Int = DatagramSocket(0, localhost).also { closeables.add(it) }.localPort

    /** A UDP server that answers every query with [answer]. */
    private fun udpServer(answer: (ByteArray) -> ByteArray): DatagramSocket {
        val socket = DatagramSocket(0, localhost).also { closeables.add(it) }
        Thread {
            val buf = ByteArray(65535)
            try {
                while (true) {
                    val p = DatagramPacket(buf, buf.size)
                    socket.receive(p)
                    val r = answer(buf.copyOf(p.length))
                    socket.send(DatagramPacket(r, r.size, p.socketAddress))
                }
            } catch (_: SocketException) {
            }
        }.apply { isDaemon = true }.start()
        return socket
    }

    private fun elapsed(block: () -> Unit): Long {
        val start = System.nanoTime()
        block()
        return (System.nanoTime() - start) / 1_000_000
    }

    @Test
    fun asksNextServerWhenFirstIsSlow() {
        val q = TestDns.query("example.com")
        val good = udpServer { TestDns.reply(it, 60, byteArrayOf(1, 2, 3, 4)) }.localPort
        var reply: ByteArray? = null
        val ms = elapsed { reply = forwarder(silentServer(), good).resolve(q) }
        assertArrayEquals(TestDns.reply(q, 60, byteArrayOf(1, 2, 3, 4)), reply)
        assertTrue("took $ms ms", ms in Forwarder.STAGGER_MS until Forwarder.DEADLINE_MS)
    }

    @Test
    fun givesUpAtDeadline() {
        val q = TestDns.query("example.com")
        var reply: ByteArray? = byteArrayOf()
        val ms = elapsed { reply = forwarder(silentServer(), silentServer()).resolve(q) }
        assertNull(reply)
        assertTrue("took $ms ms", ms in Forwarder.DEADLINE_MS until Forwarder.DEADLINE_MS + 500)
    }

    @Test
    fun ignoresRepliesWithWrongId() {
        val q = TestDns.query("example.com", id = 7)
        val wrong = udpServer { TestDns.reply(TestDns.query("example.com", id = 8), 60, byteArrayOf(9, 9, 9, 9)) }.localPort
        val good = udpServer { TestDns.reply(it, 60, byteArrayOf(1, 2, 3, 4)) }.localPort
        assertArrayEquals(TestDns.reply(q, 60, byteArrayOf(1, 2, 3, 4)), forwarder(wrong, good).resolve(q))
    }

    @Test
    fun refetchesTruncatedRepliesOverTcp() {
        val q = TestDns.query("example.com")
        val full = TestDns.reply(q, 60, *Array(200) { byteArrayOf(10, 0, 0, it.toByte()) })
        // UDP and TCP on the same port, like a real DNS server
        var udp: DatagramSocket
        var tcp: ServerSocket
        while (true) {
            udp = udpServer { Dns.fit(it, it.size, full, 512) }
            try {
                tcp = ServerSocket(udp.localPort, 1, localhost)
                break
            } catch (_: Exception) {
                udp.close()
            }
        }
        closeables.add(tcp)
        Thread {
            try {
                tcp.accept().use { s ->
                    val input = DataInputStream(s.getInputStream())
                    input.readFully(ByteArray(input.readUnsignedShort()))
                    DataOutputStream(s.getOutputStream()).apply {
                        writeShort(full.size)
                        write(full)
                        flush()
                    }
                }
            } catch (_: SocketException) {
            }
        }.apply { isDaemon = true }.start()

        val reply = forwarder(udp.localPort).resolve(q)!!
        assertFalse(Dns.isTruncated(reply))
        assertArrayEquals(full, reply)
    }

    @Test
    fun keepsTruncatedReplyWhenTcpFails() {
        val q = TestDns.query("example.com")
        val full = TestDns.reply(q, 60, *Array(200) { byteArrayOf(10, 0, 0, it.toByte()) })
        val udp = udpServer { Dns.fit(it, it.size, full, 512) } // nothing listens on TCP
        assertTrue(Dns.isTruncated(forwarder(udp.localPort).resolve(q)!!))
    }
}
