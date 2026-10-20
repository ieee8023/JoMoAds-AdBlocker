package the.jomoad.adblocker.data

/** Immutable snapshot of one blocklist, safe to hand to the UI. */
data class BlocklistConfig(
    val id: String,
    val name: String,
    val description: String,
    val category: String,
    val isEnabled: Boolean,
    val lastSynced: Long,
    val domainCount: Int,
    val blockedCount: Long,
    val isSyncing: Boolean,
    val syncFailed: Boolean
)

data class BlockedEntry(val domain: String, val count: Long)
