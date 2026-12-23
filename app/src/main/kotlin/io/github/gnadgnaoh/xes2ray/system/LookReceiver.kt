package io.github.gnadgnaoh.xes2ray.system

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.gnadgnaoh.xes2ray.model
import kotlinx.coroutines.launch

/** The VPN has come or gone, which screens and tile may not know yet. */
class LookReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        note("the VPN has come or gone")
        val result = goAsync()
        context.model.scope.launch {
            context.model.proxy.look()
            result.finish()
        }
    }
}
