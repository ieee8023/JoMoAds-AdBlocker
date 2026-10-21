package the.jomoad.adblocker

import android.content.DialogInterface
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.view.ViewGroup
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.isVisible
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import the.jomoad.adblocker.data.AppSettings
import the.jomoad.adblocker.data.AppSettings.Toggle
import the.jomoad.adblocker.data.BlockedEntry
import the.jomoad.adblocker.data.BlocklistRepository
import the.jomoad.adblocker.databinding.ActivityMainBinding
import the.jomoad.adblocker.databinding.DialogAppsBinding
import the.jomoad.adblocker.databinding.ViewSettingSwitchBinding
import the.jomoad.adblocker.ui.AppItem
import the.jomoad.adblocker.ui.Apps
import the.jomoad.adblocker.ui.AppsAdapter
import the.jomoad.adblocker.ui.BlockedAdapter
import the.jomoad.adblocker.ui.ListsAdapter
import the.jomoad.adblocker.ui.formatCount
import the.jomoad.adblocker.worker.BlocklistSyncWorker
import the.jomoad.adblocker.worker.WatchdogWorker
import com.google.android.material.color.DynamicColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import com.google.android.material.tabs.TabLayout
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetAddress

class MainActivity : AppCompatActivity() {

    companion object {
        private const val TEST_DOMAIN = "pagead2.googlesyndication.com"
        private const val REFRESH_MS = 1000L
        private const val MIN_TEST_MS = 800L
        private const val KEY_TAB = "tab"
    }

    private lateinit var b: ActivityMainBinding
    private val listsAdapter = ListsAdapter { id, enabled ->
        BlocklistRepository.setEnabled(this, id, enabled)
        refresh()
    }
    private val blockedAdapter = BlockedAdapter(
        onUnblock = { confirmUnblock(it) },
        onBlock = { block(it) },
        onOpen = { showRequesters(it) }
    )
    private val handler = Handler(Looper.getMainLooper())
    private var testing = false
    private var blocked: List<BlockedEntry> = emptyList()

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) AdBlockVpnService.start(this)
        refresh()
    }

    private val ticker = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, REFRESH_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        DynamicColors.applyToActivityIfAvailable(this)
        super.onCreate(savedInstanceState)
        b = ActivityMainBinding.inflate(layoutInflater)
        setContentView(b.root)
        // targetSdk 35+ forces edge-to-edge; keep content clear of the system bars and keyboard.
        ViewCompat.setOnApplyWindowInsetsListener(b.root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
        BlocklistSyncWorker.scheduleWeeklySync(this)
        WatchdogWorker.schedule(this)

        b.rvLists.adapter = listsAdapter
        b.rvBlocked.adapter = blockedAdapter

        b.swVpn.setOnClickListener { setVpn(b.swVpn.isChecked) }
        b.btnSync.setOnClickListener {
            BlocklistRepository.syncEnabled(this)
            refresh()
        }
        b.btnTest.setOnClickListener { runTest() }
        b.btnFlush.setOnClickListener { flushDns() }
        b.btnClear.setOnClickListener { confirmClear() }
        b.etSearch.doAfterTextChanged { showBlocked() }
        b.tvVersion.text = "Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})"
        b.tvWarning.setOnClickListener { openNetworkSettings() }
        setUpSettings()

        b.tabs.addTab(b.tabs.newTab().setText("Lists"))
        b.tabs.addTab(b.tabs.newTab().setText("Blocked"))
        b.tabs.addTab(b.tabs.newTab().setText("Settings"))
        b.tabs.addOnTabSelectedListener(object : TabLayout.OnTabSelectedListener {
            override fun onTabSelected(tab: TabLayout.Tab) = showTab(tab.position)
            override fun onTabUnselected(tab: TabLayout.Tab) {}
            override fun onTabReselected(tab: TabLayout.Tab) {}
        })
        val tab = savedInstanceState?.getInt(KEY_TAB) ?: 0
        b.tabs.getTabAt(tab)?.select()
        showTab(tab)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(KEY_TAB, b.tabs.selectedTabPosition)
    }

    override fun onResume() {
        super.onResume()
        AdBlockVpnService.resumeIfNeeded(this)
        handler.removeCallbacks(ticker)
        ticker.run()
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(ticker)
    }

    private fun showTab(position: Int) {
        b.rvLists.isVisible = position == 0
        b.pageBlocked.isVisible = position == 1
        b.pageSettings.isVisible = position == 2
    }

    private fun setVpn(on: Boolean) {
        if (on) {
            val permission = VpnService.prepare(this)
            if (permission != null) vpnPermission.launch(permission) else AdBlockVpnService.start(this)
        } else {
            AdBlockVpnService.stop(this)
        }
        refresh()
    }

    /** Pulls current state into the views. Cheap enough to run every second. */
    private fun refresh() {
        val running = AdBlockVpnService.running
        val wanted = AdBlockVpnService.isWanted(this)
        val blocklist = ActiveBlocklist.current
        val loadError = ActiveBlocklist.loadError

        b.swVpn.isChecked = wanted
        b.tvStatus.setTextIfChanged(
            when {
                running && loadError != null -> loadError
                running && blocklist != null -> "On · ${formatCount(blocklist.totalDomains)} domains blocked"
                running -> "On · Loading blocklists…"
                wanted -> "Reconnecting…"
                else -> AdBlockVpnService.lastError(this) ?: "Off"
            }
        )

        val syncing = BlocklistRepository.isSyncing
        b.btnSync.isEnabled = !syncing
        b.btnTest.isEnabled = !testing
        b.btnFlush.isEnabled = running
        val privateDns = strictPrivateDns()
        b.tvWarning.isVisible = privateDns != null
        b.tvWarning.setTextIfChanged(
            "Private DNS is set to $privateDns, which bypasses the blocker. Tap to set it to Automatic or Off."
        )
        b.rowBusy.isVisible = testing || syncing
        b.tvBusy.setTextIfChanged(if (testing) "Testing $TEST_DOMAIN…" else "Downloading blocklists…")

        listsAdapter.submitConfigs(BlocklistRepository.configs(this))
        blocked = BlocklistRepository.blockedEntries(this)
        showBlocked()
    }

    private fun showBlocked() {
        val query = b.etSearch.text?.toString()?.trim().orEmpty()
        val items = if (query.isEmpty()) blocked else blocked.filter { it.domain.contains(query, ignoreCase = true) }
        blockedAdapter.submitList(items)
        b.tvEmpty.isVisible = items.isEmpty()
        b.tvEmpty.setTextIfChanged(
            if (query.isEmpty()) "No blocked requests in the last ${BlocklistRepository.KEEP_DAYS} days" else "No matches"
        )
    }

    /** The Private DNS hostname if Android is in strict mode, which sends DNS around the tunnel. */
    private fun strictPrivateDns(): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
        val cm = getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        return cm.allNetworks.firstNotNullOfOrNull { network ->
            cm.getLinkProperties(network)?.takeIf { it.isPrivateDnsActive }?.privateDnsServerName
        }
    }

    private fun openNetworkSettings() {
        try {
            startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
        } catch (_: Exception) {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        }
    }

    // ---- Settings tab ----

    private fun setUpSettings() {
        bindToggle(
            b.setEncryptedDns, Toggle.BLOCK_ENCRYPTED_DNS, "Block encrypted DNS",
            "Stops browsers and apps from using DNS-over-HTTPS providers to get around the blocker."
        )
        bindToggle(
            b.setPublicDns, Toggle.CATCH_PUBLIC_DNS, "Catch hard-coded DNS servers",
            "Filters apps that send lookups straight to Google, Cloudflare, Quad9 and other public DNS servers."
        )
        bindToggle(
            b.setNullAddress, Toggle.NULL_ADDRESS, "Answer with 0.0.0.0",
            "Reply to blocked lookups with an empty address instead of \"no such domain\". Some apps retry less."
        )
        bindToggle(b.setIpv6, Toggle.IPV6, "IPv6", "Also filter DNS lookups made over IPv6.")
        bindToggle(
            b.setDnsCache, Toggle.DNS_CACHE, "DNS cache",
            "Remember answers so repeated lookups are faster and use less battery."
        )
        b.rowBypass.setOnClickListener { pickBypassApps() }
        showBypassSummary()
    }

    private fun bindToggle(row: ViewSettingSwitchBinding, toggle: Toggle, title: String, summary: String) {
        row.tvTitle.text = title
        row.tvSummary.text = summary
        row.sw.isChecked = AppSettings[this, toggle]
        val onChange = {
            AppSettings.set(this, toggle, row.sw.isChecked)
            if (toggle.restartsTunnel) restartTunnel()
        }
        row.sw.setOnClickListener { onChange() }
        row.root.setOnClickListener {
            row.sw.toggle()
            onChange()
        }
    }

    /** Rebuilds the tunnel so new settings take effect. Also drops Android's cached answers. */
    private fun restartTunnel() {
        if (AdBlockVpnService.running) AdBlockVpnService.flushDns(this)
    }

    private fun showBypassSummary() {
        val apps = AppSettings.bypassApps(this).map { Apps.describe(this, it).label }.sorted()
        b.tvBypass.text = when {
            apps.isEmpty() -> "Pick apps whose traffic skips the blocker, e.g. if they break."
            apps.size <= 3 -> apps.joinToString()
            else -> "${apps.take(2).joinToString()} and ${apps.size - 2} more"
        }
    }

    private fun pickBypassApps() {
        val selected = AppSettings.bypassApps(this).toMutableSet()
        // Show the dialog right away with a spinner; listing installed apps can take a few seconds
        val d = DialogAppsBinding.inflate(layoutInflater)
        d.rvApps.isVisible = false
        d.loading.isVisible = true
        d.tilSearch.isEnabled = false
        val dialog = MaterialAlertDialogBuilder(this)
            .setTitle("Bypass apps")
            .setView(d.root)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Save") { _, _ ->
                AppSettings.setBypassApps(this@MainActivity, selected)
                restartTunnel()
                showBypassSummary()
            }
            .show()
        val save = dialog.getButton(DialogInterface.BUTTON_POSITIVE)
        save.isEnabled = false

        val job = lifecycleScope.launch {
            // Already-picked apps first, so they're easy to review
            val apps = withContext(Dispatchers.IO) { Apps.launchable(this@MainActivity, selected) }
                .sortedWith(compareBy<AppItem> { it.key !in selected }.thenBy { it.label.lowercase() })
            val adapter = AppsAdapter(apps, selected)
            d.rvApps.adapter = adapter
            d.etSearch.doAfterTextChanged { adapter.filter(it?.toString()?.trim().orEmpty()) }
            d.loading.isVisible = false
            d.rvApps.isVisible = true
            d.tilSearch.isEnabled = true
            save.isEnabled = true
        }
        dialog.setOnDismissListener { job.cancel() }
    }

    /** Shows which apps looked up a blocked domain. */
    private fun showRequesters(entry: BlockedEntry) {
        lifecycleScope.launch {
            val apps = withContext(Dispatchers.IO) {
                // The same app can be recorded twice (by package and, while it was hidden, by uid)
                BlocklistRepository.appsFor(this@MainActivity, entry.domain)
                    .map { (key, count) -> Apps.describe(this@MainActivity, key) to count }
                    .groupBy { it.first.key }
                    .map { (_, same) -> same.first().first to same.sumOf { it.second } }
                    .sortedByDescending { it.second }
                    .map { (app, count) -> AppItem(app.key, app.label, "${app.detail} · ${formatCount(count)} blocked", app.icon) }
            }
            val dialog = MaterialAlertDialogBuilder(this@MainActivity).setTitle(entry.domain)
            if (apps.isEmpty()) {
                dialog.setMessage(
                    when {
                        entry.allowed -> "This domain is unblocked, so its lookups aren't recorded."
                        Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ->
                            "Seeing which apps asked for a domain needs Android 10 or newer."
                        else -> "No apps recorded yet. They're recorded from the next time this domain is blocked."
                    }
                )
            } else {
                val d = DialogAppsBinding.inflate(layoutInflater)
                d.tilSearch.isVisible = false
                d.rvApps.layoutParams.height = ViewGroup.LayoutParams.WRAP_CONTENT
                d.rvApps.adapter = AppsAdapter(apps)
                dialog.setView(d.root)
            }
            if (entry.allowed) {
                dialog.setNegativeButton("Block") { _, _ -> block(entry.domain) }
            } else {
                dialog.setNegativeButton("Unblock") { _, _ -> confirmUnblock(entry.domain) }
            }
            dialog.setPositiveButton("Close", null).show()
        }
    }

    private fun runTest() {
        if (testing) return
        testing = true
        refresh()

        lifecycleScope.launch {
            val started = SystemClock.elapsedRealtime()
            val addresses = withContext(Dispatchers.IO) {
                try {
                    InetAddress.getAllByName(TEST_DOMAIN).toList()
                } catch (_: Exception) {
                    emptyList()
                }
            }
            // Keep the pending indicator up long enough to be seen
            delay(MIN_TEST_MS - (SystemClock.elapsedRealtime() - started))
            testing = false
            refresh()

            val blocklist = ActiveBlocklist.current
            val lists = blocklist?.findBlockingLists(TEST_DOMAIN).orEmpty()
            val resolved = addresses.firstOrNull { !it.isAnyLocalAddress && !it.isLoopbackAddress }
            val success = AdBlockVpnService.running && lists.isNotEmpty() && resolved == null
            val message = when {
                success -> "$TEST_DOMAIN was blocked by ${listNames(lists)}."
                !AdBlockVpnService.running -> "The ad blocker is off. Turn it on and try again."
                blocklist == null -> "Blocklists are still loading. Try again in a moment."
                lists.isEmpty() -> "$TEST_DOMAIN isn't in any enabled list. Turn on a list such as Multi Pro."
                else -> "$TEST_DOMAIN resolved to ${resolved?.hostAddress}. Something may be bypassing " +
                        "the blocker, such as Private DNS set to a specific provider."
            }
            MaterialAlertDialogBuilder(this@MainActivity)
                .setTitle(if (success) "Test successful" else "Test failed")
                .setMessage(message)
                .setPositiveButton("OK", null)
                .show()
        }
    }

    private fun listNames(ids: List<String>): String {
        val names = BlocklistRepository.configs(this).associate { it.id to it.name }
        return ids.joinToString { names[it] ?: "the starter list" }
    }

    private fun flushDns() {
        if (!AdBlockVpnService.running) return
        AdBlockVpnService.flushDns(this)
        Toast.makeText(this, "DNS cache cleared. Restart apps that still show ads.", Toast.LENGTH_LONG).show()
    }

    private fun confirmClear() {
        MaterialAlertDialogBuilder(this)
            .setTitle("Clear blocked requests?")
            .setMessage("This resets all blocked request counts. Counts older than ${BlocklistRepository.KEEP_DAYS} days are dropped on their own.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Clear") { _, _ ->
                BlocklistRepository.clearStats(this)
                refresh()
            }
            .show()
    }

    private fun confirmUnblock(domain: String) {
        MaterialAlertDialogBuilder(this)
            .setTitle("Unblock $domain?")
            .setMessage("$domain and its subdomains won't be blocked in the future.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Unblock") { _, _ ->
                BlocklistRepository.allow(this, domain)
                // Android caches the NXDOMAIN answer; restart the tunnel so it takes effect now
                if (AdBlockVpnService.running) AdBlockVpnService.flushDns(this)
                refresh()
                Snackbar.make(b.root, "$domain unblocked", Snackbar.LENGTH_LONG)
                    .setAction("Undo") {
                        BlocklistRepository.disallow(this, domain)
                        refresh()
                    }
                    .show()
            }
            .show()
    }

    private fun block(domain: String) {
        BlocklistRepository.disallow(this, domain)
        // Drop the cached answer so the domain is blocked again right away
        if (AdBlockVpnService.running) AdBlockVpnService.flushDns(this)
        refresh()
        Toast.makeText(this, "$domain will be blocked again", Toast.LENGTH_SHORT).show()
    }

    private fun TextView.setTextIfChanged(value: String) {
        if (text.toString() != value) text = value
    }
}
