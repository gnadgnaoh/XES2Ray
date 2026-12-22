package io.github.gnadgnaoh.xes2ray.system

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import io.github.gnadgnaoh.xes2ray.model
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Goes on with the proxy after a restart of the phone or an update of the app, if there is no module for that. */
class StartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val model = context.model
        val result = goAsync()
        model.scope.launch {
            val library = model.store.loaded()
            if (library.rooted) {
                // The daemon itself remembers whether there is something to do.
                withContext(Dispatchers.IO) {
                    try {
                        model.daemon("boot").use { it.lastWords }
                    } catch (e: IOException) {
                        Log.w("XES2Ray", "no root", e)
                    }
                }
                if (intent.action == Intent.ACTION_BOOT_COMPLETED) model.store.change { it.copy(on = it.on && it.settings.autostart) }
            }
            result.finish()
        }
    }
}
