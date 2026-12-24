package io.github.gnadgnaoh.xes2ray.system

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import io.github.gnadgnaoh.xes2ray.App
import io.github.gnadgnaoh.xes2ray.proxy.finish
import java.io.File
import java.io.IOException
import kotlin.concurrent.thread
import kotlin.system.exitProcess

/**
 * Has the daemon go on while the phone still waits to be unlocked for the first time. Until then nobody can
 * read what the app has stored, so it runs in a process of its own that does without that.
 */
class EarlyReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val result = goAsync()
        thread {
            try {
                if (intent.action == Intent.ACTION_LOCKED_BOOT_COMPLETED && markIn(context).exists()) {
                    (context.applicationContext as App).daemon("boot").use { it.finish() }
                }
            } catch (e: IOException) {
                Log.w("XES2Ray", "no root", e)
            }
            result.finish()
            // This process has nothing else to do, and Android would keep it in memory.
            leave()
        }
    }

    companion object {
        /** Tests have no other process for this. */
        var leave: () -> Unit = { exitProcess(0) }

        /** It is there if the daemon has to start with the phone. This place can always be read. */
        private fun markIn(context: Context) = File(context.createDeviceProtectedStorageContext().noBackupFilesDir, "starts")

        fun set(context: Context, starts: Boolean) {
            val mark = markIn(context)
            try {
                if (starts) mark.createNewFile() else mark.delete()
            } catch (e: IOException) {
                note("cannot remember that the proxy starts with the phone", e)
            }
        }
    }
}
