package the.jomoad.adblocker

import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.isVisible
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import the.jomoad.adblocker.data.BlockedEntry
import the.jomoad.adblocker.data.BlocklistRepository
import the.jomoad.adblocker.databinding.ActivityMainBinding
import the.jomoad.adblocker.ui.BlockedAdapter
import the.jomoad.adblocker.ui.ListsAdapter
import the.jomoad.adblocker.ui.formatCount
import the.jomoad.adblocker.worker.BlocklistSyncWorker
import the.jomoad.adblocker.worker.WatchdogWorker
import com.google.android.material.color.DynamicColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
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
    private val blockedAdapter = BlockedAdapter()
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

        b.tabs.addTab(b.tabs.newTab().setText("Lists"))
        b.tabs.addTab(b.tabs.newTab().setText("Blocked"))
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
        b.tvEmpty.setTextIfChanged(if (query.isEmpty()) "No blocked requests yet" else "No matches")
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
            .setMessage("This resets all blocked request counts.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Clear") { _, _ ->
                BlocklistRepository.clearStats(this)
                refresh()
            }
            .show()
    }

    private fun TextView.setTextIfChanged(value: String) {
        if (text.toString() != value) text = value
    }
}
