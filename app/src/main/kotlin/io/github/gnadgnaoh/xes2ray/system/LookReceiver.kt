package io.github.gnadgnaoh.xes2ray.system

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.gnadgnaoh.xes2ray.model
import kotlinx.coroutines.launch

/** The VPN has come or gone, or something else than the app has switched the proxy. Screens and tile may not know yet. */
class LookReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        note("the proxy may have changed")
        val result = goAsync()
        context.model.scope.launch {
            context.model.proxy.look()
            result.finish()
        }
    }
}
