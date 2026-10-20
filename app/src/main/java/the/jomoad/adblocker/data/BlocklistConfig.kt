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

/** A blocked domain, or one the user unblocked ([allowed]), which has no count. */
/** [apps] are the package names that looked up [domain], most frequent first. */
data class BlockedEntry(
    val domain: String,
    val count: Long,
    val allowed: Boolean = false,
    val apps: List<String> = emptyList()
)
