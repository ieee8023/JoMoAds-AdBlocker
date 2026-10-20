package the.jomoad.adblocker.worker

import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import the.jomoad.adblocker.AdBlockVpnService
import java.util.concurrent.TimeUnit

/**
 * Backup for START_STICKY: some phones (e.g. ColorOS) never restart a killed service,
 * so check every 15 minutes (the WorkManager minimum) and reconnect if needed.
 */
class WatchdogWorker(context: Context, params: WorkerParameters) : Worker(context, params) {

    companion object {
        private const val WORK_NAME = "vpn_watchdog"

        fun schedule(context: Context) {
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<WatchdogWorker>(15, TimeUnit.MINUTES).build()
            )
        }
    }

    override fun doWork(): Result {
        AdBlockVpnService.resumeIfNeeded(applicationContext)
        return Result.success()
    }
}
