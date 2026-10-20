package the.jomoad.adblocker.ui

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.view.isVisible
import androidx.recyclerview.widget.RecyclerView
import the.jomoad.adblocker.data.BlocklistRepository
import the.jomoad.adblocker.databinding.ItemAppBinding

/** An app, or a system component that isn't an installed package. */
class AppItem(val key: String, val label: String, val detail: String, val icon: Drawable?)

object Apps {
    /** Looks up an app by package name, falling back to a readable name for system and unknown senders. */
    fun describe(context: Context, key: String, detail: String? = null): AppItem {
        val pm = context.packageManager
        if (key == BlocklistRepository.UNKNOWN_APP) {
            return AppItem(key, "Unknown app", detail ?: "Android couldn't tell which app asked", null)
        }
        return try {
            val info = pm.getApplicationInfo(key, 0)
            AppItem(key, pm.getApplicationLabel(info).toString(), detail ?: key, pm.getApplicationIcon(info))
        } catch (_: PackageManager.NameNotFoundException) {
            AppItem(key, "System: $key", detail ?: key, null)
        }
    }

    /** Apps with a launcher icon, plus [include] (e.g. already-picked apps without one). Slow: call off the main thread. */
    fun launchable(context: Context, include: Set<String>): List<AppItem> {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val packages = context.packageManager.queryIntentActivities(launcher, 0)
            .map { it.activityInfo.packageName }
            .toSet() + include - context.packageName
        return packages.map { describe(context, it) }
    }
}

/** App rows. With [selected], each row has a checkbox and tapping toggles it. */
class AppsAdapter(
    private val all: List<AppItem>,
    private val selected: MutableSet<String>? = null
) : RecyclerView.Adapter<AppsAdapter.Holder>() {

    private var shown = all

    fun filter(query: String) {
        shown = if (query.isEmpty()) all else all.filter {
            it.label.contains(query, ignoreCase = true) || it.key.contains(query, ignoreCase = true)
        }
        @Suppress("NotifyDataSetChanged")
        notifyDataSetChanged()
    }

    override fun getItemCount() = shown.size

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val holder = Holder(ItemAppBinding.inflate(LayoutInflater.from(parent.context), parent, false))
        if (selected != null) {
            holder.b.root.setOnClickListener {
                val position = holder.bindingAdapterPosition
                if (position == RecyclerView.NO_POSITION) return@setOnClickListener
                val key = shown[position].key
                if (!selected.add(key)) selected.remove(key)
                notifyItemChanged(position)
            }
        } else {
            holder.b.root.isClickable = false
        }
        return holder
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        val app = shown[position]
        val b = holder.b
        if (app.icon != null) b.ivIcon.setImageDrawable(app.icon) else b.ivIcon.setImageResource(android.R.drawable.sym_def_app_icon)
        b.tvLabel.text = app.label
        b.tvDetail.text = app.detail
        b.cb.isVisible = selected != null
        b.cb.isChecked = selected?.contains(app.key) == true
    }

    class Holder(val b: ItemAppBinding) : RecyclerView.ViewHolder(b.root)
}
