package the.jomoad.adblocker

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import the.jomoad.adblocker.data.BlocklistRepository
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.util.concurrent.Executors

/**
 * DNS-only VPN: routes the VPN's DNS server into a tunnel, answers blocked names with NXDOMAIN
 * and forwards everything else upstream.
 *
 * Whether the user wants it on is persisted, so the service reconnects after crashes, tunnel
 * failures, the process being killed, reboots and app updates. It gives up if failures repeat
 * too often, so a persistent problem can't turn into a restart loop.
 */
class AdBlockVpnService : VpnService() {

    companion object {
        private const val ACTION_START = "the.jomoad.adblocker.START"
        private const val ACTION_STOP = "the.jomoad.adblocker.STOP"
        private const val ACTION_RESTART = "the.jomoad.adblocker.RESTART"
        private const val ACTION_RESUME = "the.jomoad.adblocker.RESUME"

        private const val VPN_ADDRESS = "10.0.0.2"
        private const val VPN_DNS = "10.0.0.1"

        private const val RETRY_DELAY_MS = 3_000L
        private const val MAX_FAILURES = 5
        private const val FAILURE_WINDOW_MS = 10 * 60_000L

        private const val PREFS = "vpn_state"
        private const val KEY_WANTED = "wanted"
        private const val KEY_ERROR = "error"
        private const val KEY_FAILURES = "failures"

        /** True while the tunnel is up. Only changed on the main thread. */
        @Volatile
        var running = false
            private set

        fun start(context: Context) = send(context, ACTION_START)
        fun stop(context: Context) = send(context, ACTION_STOP)

        /** Re-creates the tunnel, which makes Android drop its cached DNS answers. */
        fun flushDns(context: Context) = send(context, ACTION_RESTART)

        /**
         * Brings the VPN back if the user wants it on but it isn't running (e.g. after the
         * process was killed and the OS didn't restart it). Counts toward the failure limit.
         */
        fun resumeIfNeeded(context: Context) {
            if (running || !isWanted(context) || VpnService.prepare(context) != null) return
            try {
                send(context, ACTION_RESUME)
            } catch (_: Exception) {
                // Background start not allowed right now; the next check will try again
            }
        }

        fun isWanted(context: Context): Boolean = prefs(context).getBoolean(KEY_WANTED, false)
        fun lastError(context: Context): String? = prefs(context).getString(KEY_ERROR, null)

        private fun send(context: Context, action: String) {
            context.startService(Intent(context, AdBlockVpnService::class.java).setAction(action))
        }

        private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    }

    private val main = Handler(Looper.getMainLooper())
    private val pool = Executors.newFixedThreadPool(8)
    private lateinit var upstream: UpstreamDns
    private var tun: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        upstream = UpstreamDns(this).also { it.start() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                setWanted(false, null)
                shutdown()
                return START_NOT_STICKY
            }
            ACTION_START, SERVICE_INTERFACE -> { // SERVICE_INTERFACE: started by Android's always-on VPN
                setWanted(true, null)
                prefs(this).edit().remove(KEY_FAILURES).commit()
                connect()
            }
            ACTION_RESTART -> if (isWanted(this)) {
                disconnect()
                connect()
            }
            else -> { // ACTION_RESUME, or restarted by Android after our process died
                if (!isWanted(this)) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                if (!running) recover("The app was restarted")
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // The user turned the VPN off in system settings, or another VPN app took over
        setWanted(false, "Turned off by Android (another VPN may have started)")
        shutdown()
    }

    override fun onDestroy() {
        main.removeCallbacksAndMessages(null)
        disconnect()
        ActiveBlocklist.clear()
        upstream.stop()
        pool.shutdownNow()
    }

    private fun setWanted(wanted: Boolean, error: String?) {
        prefs(this).edit().putBoolean(KEY_WANTED, wanted).putString(KEY_ERROR, error).commit()
    }

    private fun shutdown() {
        main.removeCallbacksAndMessages(null)
        disconnect()
        ActiveBlocklist.clear()
        stopSelf()
    }

    private fun connect() {
        if (running) return
        main.removeCallbacksAndMessages(null)
        val fd = try {
            Builder()
                .setSession(getString(R.string.app_name))
                .addAddress(VPN_ADDRESS, 32)
                .addDnsServer(VPN_DNS)
                .addRoute(VPN_DNS, 32)
                .setBlocking(true)
                .establish()
        } catch (_: Exception) {
            null
        }
        if (fd == null) {
            if (prepare(this) != null) {
                setWanted(false, "VPN permission was removed")
                shutdown()
            } else {
                scheduleRecover("Couldn't start the VPN")
            }
            return
        }
        tun = fd
        running = true
        ActiveBlocklist.reload(this)
        Thread({ readLoop(fd) }, "dns-tunnel").start()
    }

    private fun disconnect() {
        running = false
        val fd = tun
        tun = null
        try {
            fd?.close()
        } catch (_: Exception) {
        }
    }

    private fun scheduleRecover(reason: String) {
        main.postDelayed({ recover(reason) }, RETRY_DELAY_MS)
    }

    /** Reconnects after a failure, unless failures keep repeating. Failures are persisted so crash loops count too. */
    private fun recover(reason: String) {
        if (running || !isWanted(this)) return
        val now = System.currentTimeMillis()
        val failures = prefs(this).getString(KEY_FAILURES, "").orEmpty()
            .split(',')
            .mapNotNull { it.toLongOrNull() }
            .filter { now - it < FAILURE_WINDOW_MS } + now
        prefs(this).edit().putString(KEY_FAILURES, failures.joinToString(",")).commit()
        if (failures.size > MAX_FAILURES) {
            setWanted(false, "Stopped after repeated failures: $reason")
            shutdown()
            return
        }
        connect()
    }

    private fun readLoop(fd: ParcelFileDescriptor) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        try {
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                val query = Ip.parseDnsQuery(buf, n) ?: continue
                pool.execute { handle(query, output) }
            }
        } catch (_: Exception) {
            // Tunnel closed or pool shut down
        }
        // If this tunnel is still the current one, it died on its own: reconnect
        main.post {
            if (tun === fd) {
                disconnect()
                scheduleRecover("The tunnel stopped unexpectedly")
            }
        }
    }

    private fun handle(query: Ip.UdpPacket, output: FileOutputStream) {
        try {
            val reply = answer(query.payload) ?: return
            val packet = Ip.buildUdp(query.dst, query.src, 53, query.srcPort, reply)
            synchronized(output) { output.write(packet) }
        } catch (_: Exception) {
        }
    }

    private fun answer(query: ByteArray): ByteArray? {
        val q = Dns.parseQuestion(query)
        if (q != null) {
            val lists = ActiveBlocklist.current?.findBlockingLists(q.first)
            if (lists != null) {
                BlocklistRepository.recordBlocked(this, q.first, lists)
                return Dns.nxdomain(query, q.second)
            }
        }
        return forward(query)
    }

    /** Tries the current network's DNS servers in order, then the fallback. */
    private fun forward(query: ByteArray): ByteArray? {
        for (server in upstream.servers) {
            try {
                DatagramSocket().use { socket ->
                    protect(socket)
                    server.network?.bindSocket(socket)
                    socket.soTimeout = 2000
                    socket.send(DatagramPacket(query, query.size, server.address, 53))
                    val resp = ByteArray(4096)
                    val p = DatagramPacket(resp, resp.size)
                    socket.receive(p)
                    return resp.copyOf(p.length)
                }
            } catch (_: Exception) {
                // Try the next server
            }
        }
        return null
    }
}
