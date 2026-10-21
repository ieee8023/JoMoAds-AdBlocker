package the.jomoad.adblocker

import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * Sends queries to the upstream servers. Asks the first server and, if it hasn't answered after
 * [STAGGER_MS], the next one as well; the first reply wins. Gives up after [DEADLINE_MS].
 * Truncated replies are fetched again over TCP, since the tunnel only carries UDP.
 *
 * [protect] keeps a socket out of the tunnel (VpnService.protect).
 */
class Forwarder(
    private val servers: () -> List<UpstreamDns.Server>,
    private val protect: (Any) -> Unit
) {

    /** The full reply, or null if no server answered in time. */
    fun resolve(query: ByteArray): ByteArray? {
        val (server, reply) = udp(query) ?: return null
        if (!Dns.isTruncated(reply)) return reply
        return try {
            tcp(query, server)
        } catch (_: Exception) {
            reply
        }
    }

    private fun udp(query: ByteArray): Pair<UpstreamDns.Server, ByteArray>? {
        val servers = servers()
        val open = ArrayList<Pair<UpstreamDns.Server, DatagramSocket>>()
        val buf = ByteArray(MAX_REPLY)
        val packet = DatagramPacket(buf, buf.size)
        val deadline = now() + DEADLINE_MS
        var next = 0
        var nextAt = 0L
        try {
            while (true) {
                val t = now()
                if (t >= deadline) return null
                if (next < servers.size && (t >= nextAt || open.isEmpty())) {
                    val server = servers[next++]
                    send(server, query)?.let { open.add(server to it) }
                    nextAt = t + STAGGER_MS
                    continue
                }
                if (open.isEmpty()) return null // every server failed to send

                // Wait until the next server is due; share the time between the open sockets
                val wait = (if (next < servers.size) minOf(nextAt, deadline) else deadline) - t
                val slice = if (open.size == 1) wait else minOf(wait, POLL_MS)
                val it = open.iterator()
                while (it.hasNext()) {
                    val (server, socket) = it.next()
                    try {
                        socket.soTimeout = slice.toInt().coerceAtLeast(1)
                        packet.length = buf.size
                        socket.receive(packet)
                        // Ignore stray datagrams that don't answer this query
                        if (packet.length >= 12 && buf[0] == query[0] && buf[1] == query[1]) {
                            return server to buf.copyOf(packet.length)
                        }
                    } catch (_: SocketTimeoutException) {
                    } catch (_: IOException) {
                        // e.g. port unreachable: drop this server and move on to the next one now
                        socket.close()
                        it.remove()
                        nextAt = 0L
                    }
                }
            }
        } finally {
            for ((_, socket) in open) socket.close()
        }
    }

    private fun send(server: UpstreamDns.Server, query: ByteArray): DatagramSocket? {
        val socket = DatagramSocket()
        return try {
            protect(socket)
            server.network?.bindSocket(socket)
            socket.connect(InetSocketAddress(server.address, server.port))
            socket.send(DatagramPacket(query, query.size))
            socket
        } catch (_: Exception) {
            socket.close()
            null
        }
    }

    private fun tcp(query: ByteArray, server: UpstreamDns.Server): ByteArray {
        Socket().use { socket ->
            protect(socket)
            server.network?.bindSocket(socket)
            socket.connect(InetSocketAddress(server.address, server.port), TCP_TIMEOUT_MS)
            socket.soTimeout = TCP_TIMEOUT_MS
            // DNS over TCP: each message is preceded by its 2-byte length
            val out = socket.getOutputStream()
            out.write(byteArrayOf((query.size ushr 8).toByte(), query.size.toByte()) + query)
            out.flush()
            val input = DataInputStream(socket.getInputStream())
            val reply = ByteArray(input.readUnsignedShort())
            input.readFully(reply)
            if (reply.size < 12 || reply[0] != query[0] || reply[1] != query[1]) throw IOException("Bad reply")
            return reply
        }
    }

    private fun now() = System.nanoTime() / 1_000_000

    companion object {
        const val STAGGER_MS = 400L
        const val DEADLINE_MS = 2500L
        private const val POLL_MS = 50L
        private const val TCP_TIMEOUT_MS = 2000
        private const val MAX_REPLY = 65535
    }
}
