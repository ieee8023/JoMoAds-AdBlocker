package the.jomoad.adblocker.data

import android.content.Context

/** User options from the Settings tab. Read on every lookup, so kept in SharedPreferences' memory cache. */
object AppSettings {

    private const val PREFS = "settings"
    private const val KEY_BYPASS_APPS = "bypass_apps"

    /** On/off options. [restartsTunnel]: the change only applies once the tunnel is rebuilt. */
    enum class Toggle(val key: String, val default: Boolean, val restartsTunnel: Boolean) {
        BLOCK_ENCRYPTED_DNS("block_encrypted_dns", true, true),
        CATCH_PUBLIC_DNS("catch_public_dns", true, true),
        NULL_ADDRESS("null_address", false, true),
        IPV6("ipv6", true, true),
        DNS_CACHE("dns_cache", true, false)
    }

    operator fun get(context: Context, t: Toggle): Boolean = prefs(context).getBoolean(t.key, t.default)

    fun set(context: Context, t: Toggle, value: Boolean) {
        prefs(context).edit().putBoolean(t.key, value).apply()
    }

    /** Packages whose traffic skips the VPN entirely. */
    fun bypassApps(context: Context): Set<String> =
        prefs(context).getStringSet(KEY_BYPASS_APPS, null)?.toSet().orEmpty()

    fun setBypassApps(context: Context, packages: Set<String>) {
        prefs(context).edit().putStringSet(KEY_BYPASS_APPS, packages.toSet()).apply()
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
