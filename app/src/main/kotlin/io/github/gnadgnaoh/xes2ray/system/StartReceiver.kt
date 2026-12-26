package io.github.gnadgnaoh.xes2ray.system

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.model
import io.github.gnadgnaoh.xes2ray.proxy.finish
import io.github.gnadgnaoh.xes2ray.vpn.ProxyVpn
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
            val goesOn = library.on && (library.settings.autostart || intent.action != Intent.ACTION_BOOT_COMPLETED)
            note("${intent.action}: was on: ${library.on}, goes on: $goesOn")
            when {
                // The user may have taken back the permission.
                !library.settings.mode.needsRoot && goesOn && VpnService.prepare(context) == null -> {
                    context.startForegroundService(Intent(context, ProxyVpn::class.java))
                }
                !library.settings.mode.needsRoot -> {
                    // It stays off, unless Android itself has started it.
                    model.store.change { it.copy(on = false) }
                    model.proxy.look()
                }
                library.rooted -> {
                    // Whatever the daemon says itself is right, also if only Android has started again and not the phone.
                    if (model.proxy.state.value.status == null) model.store.change { it.copy(on = goesOn) }
                    // It remembers whether there is something to do.
                    callDaemon(model)
                }
            }
            result.finish()
        }
    }

    private suspend fun callDaemon(model: Model) = withContext(Dispatchers.IO) {
        try {
            model.daemon("boot").use { it.finish() }
        } catch (e: IOException) {
            note("no root", e)
        }
    }
}
