package io.github.gnadgnaoh.xes2ray

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown
import io.github.gnadgnaoh.xes2ray.system.Notices
import io.github.gnadgnaoh.xes2ray.system.note
import kotlinx.coroutines.launch

/** Hears from xes2rayd that the proxy has failed too often. The daemon knows this class by its name. */
class ProblemReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val problem = intent.getStringExtra("problem") ?: return
        note("xes2rayd has a problem: $problem")
        val result = goAsync()
        context.model.scope.launch {
            val blocks = context.model.store.loaded().settings.whenDown == WhenDown.Block
            context.getSystemService(NotificationManager::class.java).notify(Notices.PROBLEM, Notices(context).problem(problem, blocks))
            result.finish()
        }
    }

    companion object {
        /** Once the user is in the app, that tells how things are. */
        fun dismiss(context: Context) = context.getSystemService(NotificationManager::class.java).cancel(Notices.PROBLEM)
    }
}
