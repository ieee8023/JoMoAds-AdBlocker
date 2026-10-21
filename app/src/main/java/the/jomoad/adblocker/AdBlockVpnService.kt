package the.jomoad.adblocker

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import the.jomoad.adblocker.data.AppSettings
import the.jomoad.adblocker.data.AppSettings.Toggle
import the.jomoad.adblocker.data.BlocklistRepository
import the.jomoad.adblocker.ui.Apps
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * DNS-only VPN: routes the VPN's DNS server (and optionally well-known public DNS servers) into a
 * tunnel, answers blocked names with NXDOMAIN or 0.0.0.0 and forwards everything else upstream.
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
        private const val VPN_ADDRESS6 = "fd00:6a6f:6d6f::2"
        private const val VPN_DNS6 = "fd00:6a6f:6d6f::1"
        /** Large enough for big DNS replies (e.g. fetched over TCP) to reach the asker in one packet. */
        private const val MTU = 9000
        private const val MAX_UDP_REPLY = MTU - 48 // minus IPv6 + UDP headers

        private const val WORKERS = 16
        private const val QUEUE = 256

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

        /** Re-creates the tunnel, which applies new settings and makes Android drop its cached DNS answers. */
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
    /** Bounded, so a burst of slow lookups can't pile up; lookups beyond it are dropped and the asker retries. */
    private val pool = ThreadPoolExecutor(
        WORKERS, WORKERS, 30, TimeUnit.SECONDS, ArrayBlockingQueue(QUEUE), ThreadPoolExecutor.DiscardPolicy()
    ).apply { allowCoreThreadTimeOut(true) }
    private lateinit var upstream: UpstreamDns
    private lateinit var forwarder: Forwarder
    private var tun: ParcelFileDescriptor? = null

    /** Replaced on every connect, so flushing DNS also empties it. */
    @Volatile
    private var cache = DnsCache()
    private val appNames = ConcurrentHashMap<Int, String>()

    override fun onCreate() {
        super.onCreate()
        // Another network's resolver may answer differently (e.g. local names), so start over
        upstream = UpstreamDns(this) { cache.clear() }.also { it.start() }
        forwarder = Forwarder({ upstream.servers }) { socket ->
            when (socket) {
                is DatagramSocket -> protect(socket)
                is Socket -> protect(socket)
            }
        }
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
            ACTION_RESTART -> if (isWanted(this)) reconnect()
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
            buildTunnel().establish()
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
        cache = DnsCache()
        running = true
        ActiveBlocklist.reload(this)
        Thread({ readLoop(fd) }, "dns-tunnel").start()
    }

    /**
     * Swaps in a fresh tunnel, which picks up new settings and makes Android drop its cached
     * answers. The new one is established before the old one is closed: closing first can make
     * Android tear down the VPN network after the new tunnel is up, leaving DNS with nowhere to go.
     */
    private fun reconnect() {
        val old = tun
        if (!running || old == null) {
            connect()
            return
        }
        val fd = try {
            buildTunnel().establish()
        } catch (_: Exception) {
            null
        }
        if (fd == null) {
            disconnect()
            scheduleRecover("Couldn't restart the VPN")
            return
        }
        tun = fd
        cache = DnsCache()
        try {
            old.close()
        } catch (_: Exception) {
        }
        Thread({ readLoop(fd) }, "dns-tunnel").start()
    }

    private fun buildTunnel(): Builder {
        val ipv6 = AppSettings[this, Toggle.IPV6]
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .addAddress(VPN_ADDRESS, 32)
            .addDnsServer(VPN_DNS)
            .addRoute(VPN_DNS, 32)
            .setMtu(MTU)
            .setBlocking(true)
        if (ipv6) {
            builder.addAddress(VPN_ADDRESS6, 128)
                .addDnsServer(VPN_DNS6)
                .addRoute(VPN_DNS6, 128)
        }
        if (AppSettings[this, Toggle.CATCH_PUBLIC_DNS]) {
            // Only port 53 gets answered; anything else sent to these addresses is dropped
            for (ip in DnsBypass.publicDnsServers) {
                if (ip is Inet4Address) builder.addRoute(ip, 32) else if (ipv6) builder.addRoute(ip, 128)
            }
        }
        for (pkg in AppSettings.bypassApps(this)) {
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                // Uninstalled since it was picked
            }
        }
        return builder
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
            val reply = answer(query) ?: return
            val packet = Ip.buildUdp(query.dst, query.src, 53, query.srcPort, reply)
            synchronized(output) { output.write(packet) }
        } catch (_: Exception) {
        }
    }

    private fun answer(packet: Ip.UdpPacket): ByteArray? {
        val query = packet.payload
        val (name, end) = Dns.parseQuestion(query) ?: return forwarder.resolve(query)
        val blockEncrypted = AppSettings[this, Toggle.BLOCK_ENCRYPTED_DNS]
        // Firefox only turns off its own DNS-over-HTTPS on "no such domain", so never answer 0.0.0.0 here
        if (blockEncrypted && DnsBypass.isFirefoxCanary(name)) return Dns.nxdomain(query, end)

        val lists = ActiveBlocklist.current?.findBlockingLists(name)
        val encrypted = blockEncrypted && DnsBypass.isEncryptedDnsHost(name)
        if ((lists != null || encrypted) && !BlocklistRepository.isAllowed(this, name)) {
            BlocklistRepository.recordBlocked(this, name, lists.orEmpty(), requester(packet))
            return if (AppSettings[this, Toggle.NULL_ADDRESS]) Dns.nullAddress(query, end) else Dns.nxdomain(query, end)
        }

        val reply = if (AppSettings[this, Toggle.DNS_CACHE]) {
            val cache = cache
            val key = Dns.cacheKey(query, name, end)
            cache.get(key, query, end) ?: forwarder.resolve(query)?.also { cache.put(key, query, end, it) }
        } else {
            forwarder.resolve(query)
        }
        if (reply == null) return Dns.servfail(query, end)
        return Dns.fit(query, end, reply, minOf(Dns.maxUdpSize(query, end), MAX_UDP_REPLY))
    }

    /** The app that sent this query (package or system name), or null if Android can't tell us. */
    private fun requester(packet: Ip.UdpPacket): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        val uid = try {
            getSystemService(ConnectivityManager::class.java).getConnectionOwnerUid(
                OsConstants.IPPROTO_UDP,
                InetSocketAddress(InetAddress.getByAddress(packet.src), packet.srcPort),
                InetSocketAddress(InetAddress.getByAddress(packet.dst), 53)
            )
        } catch (_: Exception) {
            -1
        }
        if (uid < 0) return BlocklistRepository.UNKNOWN_APP
        return appNames.computeIfAbsent(uid) {
            packageManager.getPackagesForUid(uid)?.singleOrNull() ?: packageManager.getNameForUid(uid) ?: "${Apps.UID_PREFIX}$uid"
        }
    }
}
