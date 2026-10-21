package the.jomoad.adblocker.ui

import android.content.Context
import android.graphics.drawable.Drawable
import android.text.format.DateUtils
import android.util.TypedValue
import android.view.LayoutInflater
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.view.isVisible
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import the.jomoad.adblocker.data.BlockedEntry
import the.jomoad.adblocker.data.BlocklistConfig
import the.jomoad.adblocker.databinding.ItemBlockedEntryBinding
import the.jomoad.adblocker.databinding.ItemBlocklistBinding
import the.jomoad.adblocker.databinding.ItemListHeaderBinding
import java.text.NumberFormat

private val numbers: NumberFormat = NumberFormat.getIntegerInstance()

fun formatCount(n: Number): String = numbers.format(n)

sealed class ListRow {
    data class Header(val title: String) : ListRow()
    data class Item(val config: BlocklistConfig) : ListRow()
}

/** Blocklists grouped by category, each with an on/off switch. */
class ListsAdapter(
    private val onToggle: (id: String, enabled: Boolean) -> Unit
) : ListAdapter<ListRow, RecyclerView.ViewHolder>(Diff) {

    fun submitConfigs(configs: List<BlocklistConfig>) {
        val rows = ArrayList<ListRow>()
        for ((category, items) in configs.groupBy { it.category }) {
            rows += ListRow.Header(category)
            items.mapTo(rows) { ListRow.Item(it) }
        }
        rows += ListRow.Header("Blocklists by HaGeZi")
        submitList(rows)
    }

    override fun getItemViewType(position: Int) = if (getItem(position) is ListRow.Header) 0 else 1

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
        val inflater = LayoutInflater.from(parent.context)
        return if (viewType == 0) {
            HeaderHolder(ItemListHeaderBinding.inflate(inflater, parent, false))
        } else {
            ItemHolder(ItemBlocklistBinding.inflate(inflater, parent, false))
        }
    }

    override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
        when (val row = getItem(position)) {
            is ListRow.Header -> (holder as HeaderHolder).b.tvTitle.text = row.title
            is ListRow.Item -> (holder as ItemHolder).bind(row.config)
        }
    }

    class HeaderHolder(val b: ItemListHeaderBinding) : RecyclerView.ViewHolder(b.root)

    inner class ItemHolder(private val b: ItemBlocklistBinding) : RecyclerView.ViewHolder(b.root) {
        private var id = ""

        init {
            b.root.setOnClickListener {
                b.swEnabled.toggle()
                onToggle(id, b.swEnabled.isChecked)
            }
            b.swEnabled.setOnClickListener { onToggle(id, b.swEnabled.isChecked) }
        }

        fun bind(c: BlocklistConfig) {
            id = c.id
            b.tvName.text = c.name
            b.tvDescription.text = c.description
            b.tvMeta.text = when {
                c.isSyncing -> "Downloading…"
                c.syncFailed -> "Download failed. Tap Sync to retry."
                c.lastSynced == 0L -> "Not downloaded"
                else -> "${formatCount(c.domainCount)} domains · ${formatCount(c.blockedCount)} blocked · " +
                        DateUtils.getRelativeTimeSpanString(c.lastSynced)
            }
            b.progress.isVisible = c.isSyncing
            b.swEnabled.isChecked = c.isEnabled
        }
    }

    private object Diff : DiffUtil.ItemCallback<ListRow>() {
        override fun areItemsTheSame(a: ListRow, b: ListRow) = when {
            a is ListRow.Header && b is ListRow.Header -> a.title == b.title
            a is ListRow.Item && b is ListRow.Item -> a.config.id == b.config.id
            else -> false
        }

        override fun areContentsTheSame(a: ListRow, b: ListRow) = a == b
    }
}

/** Blocked domains with how many times each was blocked. Tapping a row calls [onOpen]. */
class BlockedAdapter(
    private val onUnblock: (domain: String) -> Unit,
    private val onBlock: (domain: String) -> Unit,
    private val onOpen: (entry: BlockedEntry) -> Unit
) : ListAdapter<BlockedEntry, BlockedAdapter.Holder>(Diff) {

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val holder = Holder(ItemBlockedEntryBinding.inflate(LayoutInflater.from(parent.context), parent, false))
        holder.b.btnUnblock.setOnClickListener {
            val position = holder.bindingAdapterPosition
            if (position == RecyclerView.NO_POSITION) return@setOnClickListener
            val entry = getItem(position)
            if (entry.allowed) onBlock(entry.domain) else onUnblock(entry.domain)
        }
        holder.b.root.setOnClickListener {
            val position = holder.bindingAdapterPosition
            if (position != RecyclerView.NO_POSITION) onOpen(getItem(position))
        }
        return holder
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        val entry = getItem(position)
        holder.b.tvDomain.text = entry.domain
        holder.b.tvCount.text = if (entry.allowed) "–" else formatCount(entry.count)
        holder.b.btnUnblock.text = if (entry.allowed) "Block" else "Unblock"
        bindApps(holder.b.llApps, entry.apps)
    }

    /** A tight row of small app icons, with "+N" when there are more than fit. */
    private fun bindApps(row: LinearLayout, recorded: List<String>) {
        row.removeAllViews()
        val apps = recorded.map { key -> resolved.getOrPut(key) { Apps.resolve(row.context, key) } }.distinct()
        row.isVisible = apps.isNotEmpty()
        if (apps.isEmpty()) return
        val context = row.context
        val size = dp(context, 16)
        val gap = dp(context, 3)
        for (key in apps.take(MAX_ICONS)) {
            row.addView(ImageView(context).apply {
                setImageDrawable(icon(context, key))
                contentDescription = key
            }, LinearLayout.LayoutParams(size, size).apply { marginEnd = gap })
        }
        if (apps.size > MAX_ICONS) {
            row.addView(TextView(context).apply {
                text = "+${apps.size - MAX_ICONS}"
                setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelSmall)
            })
        }
    }

    // Lookups hit PackageManager, so remember them across rebinds
    private val icons = HashMap<String, Drawable?>()
    private val resolved = HashMap<String, String>()

    private fun icon(context: Context, key: String): Drawable? = icons.getOrPut(key) {
        Apps.describe(context, key).icon ?: context.getDrawable(android.R.drawable.sym_def_app_icon)
    }

    private fun dp(context: Context, value: Int) =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), context.resources.displayMetrics).toInt()

    class Holder(val b: ItemBlockedEntryBinding) : RecyclerView.ViewHolder(b.root)

    private companion object {
        const val MAX_ICONS = 8
    }

    private object Diff : DiffUtil.ItemCallback<BlockedEntry>() {
        override fun areItemsTheSame(a: BlockedEntry, b: BlockedEntry) = a.domain == b.domain
        override fun areContentsTheSame(a: BlockedEntry, b: BlockedEntry) = a == b
    }
}
