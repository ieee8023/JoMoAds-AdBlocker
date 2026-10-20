package the.jomoad.adblocker

import java.net.InetAddress

/** Ways apps get around the system DNS, which the blocker can shut off. */
object DnsBypass {

    /** Firefox turns off its DNS-over-HTTPS when this name doesn't resolve. */
    const val FIREFOX_CANARY = "use-application-dns.net"

    /** DNS-over-HTTPS and DNS-over-TLS providers browsers and apps use. Subdomains are included. */
    private val encryptedDnsHosts = setOf(
        "dns.google", "dns.google.com",
        "cloudflare-dns.com", "one.one.one.one",
        "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
        "doh.opendns.com", "doh.familyshield.opendns.com",
        "dns.adguard.com", "dns.adguard-dns.com", "dns-family.adguard.com", "unfiltered.adguard-dns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "doh.mullvad.net", "dns.mullvad.net",
        "dns.controld.com", "freedns.controld.com",
        "doh.dns.sb",
        "dns.alidns.com", "doh.pub", "dns.pub",
        "doh.xfinity.com"
    )

    /** Public DNS servers apps send lookups to directly. Routing them into the tunnel filters those too. */
    val publicDnsServers: List<InetAddress> = listOf(
        "8.8.8.8", "8.8.4.4",                           // Google
        "1.1.1.1", "1.0.0.1",                           // Cloudflare
        "9.9.9.9", "149.112.112.112",                   // Quad9
        "208.67.222.222", "208.67.220.220",             // OpenDNS
        "94.140.14.14", "94.140.15.15",                 // AdGuard
        "185.228.168.9", "185.228.169.9",               // CleanBrowsing
        "76.76.2.0", "76.76.10.0",                      // Control D
        "2001:4860:4860::8888", "2001:4860:4860::8844",
        "2606:4700:4700::1111", "2606:4700:4700::1001",
        "2620:fe::fe", "2620:fe::9",
        "2620:119:35::35", "2620:119:53::53",
        "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"
    ).map { InetAddress.getByName(it) } // literals: no lookup happens

    fun isEncryptedDnsHost(domain: String): Boolean {
        var d = domain.lowercase().trimEnd('.')
        while (true) {
            if (d in encryptedDnsHosts) return true
            val i = d.indexOf('.')
            if (i < 0) return false
            d = d.substring(i + 1)
        }
    }

    fun isFirefoxCanary(domain: String) = domain.lowercase().trimEnd('.') == FIREFOX_CANARY
}
