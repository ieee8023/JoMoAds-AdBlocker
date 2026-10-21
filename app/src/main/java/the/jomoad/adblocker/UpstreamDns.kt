package the.jomoad.adblocker

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Tracks the DNS servers of the network the phone would use without the VPN (Wi-Fi or Ethernet
 * first, then mobile data), so lookups go to the local network's resolver. Falls back to Cloudflare
 * over IPv4, then IPv6 for IPv6-only networks.
 * [onChange] runs when the servers change, e.g. on joining another Wi-Fi network.
 */
class UpstreamDns(context: Context, private val onChange: () -> Unit) {

    class Server(val address: InetAddress, val network: Network?, val port: Int = 53)

    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val caps = ConcurrentHashMap<Network, NetworkCapabilities>()
    private val links = ConcurrentHashMap<Network, LinkProperties>()

    /** Servers to try in order; always ends with the fallback. */
    @Volatile
    var servers: List<Server> = FALLBACK
        private set

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, nc: NetworkCapabilities) {
            caps[network] = nc
            update()
        }

        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            links[network] = lp
            update()
        }

        override fun onLost(network: Network) {
            caps.remove(network)
            links.remove(network)
            update()
        }
    }

    fun start() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        cm.registerNetworkCallback(request, callback)
    }

    fun stop() {
        try {
            cm.unregisterNetworkCallback(callback)
        } catch (_: Exception) {
        }
    }

    private fun update() {
        val best = links.entries
            .mapNotNull { (network, lp) ->
                val nc = caps[network] ?: return@mapNotNull null
                if (lp.dnsServers.isEmpty()) null else Triple(network, nc, lp)
            }
            .minByOrNull { (_, nc, _) -> rank(nc) }
        val next = best?.let { (network, _, lp) -> lp.dnsServers.map { Server(it, network) } }.orEmpty() + FALLBACK
        // Capabilities change often (e.g. signal strength); only report actual server changes
        if (next.map { it.address to it.network } == servers.map { it.address to it.network }) return
        servers = next
        onChange()
    }

    private fun rank(nc: NetworkCapabilities): Int {
        val transport = when {
            nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 0
            nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
            nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
            else -> 3
        }
        val validated = if (nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 0 else 10
        return transport + validated
    }

    companion object {
        private val FALLBACK = listOf("1.1.1.1", "2606:4700:4700::1111")
            .map { Server(InetAddress.getByName(it), null) } // literals: no lookup happens
    }
}
