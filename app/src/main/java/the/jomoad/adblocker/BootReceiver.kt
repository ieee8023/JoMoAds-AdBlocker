package the.jomoad.adblocker

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Turns the blocker back on after a reboot or app update if it was on before. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        AdBlockVpnService.resumeIfNeeded(context)
    }
}
