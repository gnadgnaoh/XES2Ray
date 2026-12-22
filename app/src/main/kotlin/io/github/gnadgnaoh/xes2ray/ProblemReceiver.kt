package io.github.gnadgnaoh.xes2ray

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown
import kotlinx.coroutines.launch

/** Hears from xes2rayd that the proxy has failed too often. The daemon knows this class by its name. */
class ProblemReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val problem = intent.getStringExtra("problem") ?: return
        val result = goAsync()
        context.model.scope.launch {
            val blocks = context.model.store.loaded().settings.whenDown == WhenDown.Block
            notify(context, problem, blocks)
            result.finish()
        }
    }

    private fun notify(context: Context, problem: String, blocks: Boolean) {
        val vietnamese = context.resources.configuration.locales[0].language == "vi"
        fun t(en: String, vi: String) = if (vietnamese) vi else en
        val text = if (blocks) {
            t("Apps have no internet until it works again.", "Các app tạm thời không có mạng cho tới khi proxy chạy lại.")
        } else {
            t("Apps now use the network directly.", "Các app đang dùng mạng trực tiếp, không qua proxy.")
        }
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, t("Problems", "Sự cố"), NotificationManager.IMPORTANCE_HIGH))
        val open = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val notification = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle(t("The proxy has stopped", "Proxy đã dừng"))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$text\n$problem"))
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        manager.notify(ID, notification)
    }

    companion object {
        private const val CHANNEL = "problems"
        private const val ID = 1

        /** Once the user is in the app, that tells how things are. */
        fun dismiss(context: Context) = context.getSystemService(NotificationManager::class.java).cancel(ID)
    }
}
