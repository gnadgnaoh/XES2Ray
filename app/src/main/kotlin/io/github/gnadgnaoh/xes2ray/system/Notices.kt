package io.github.gnadgnaoh.xes2ray.system

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import io.github.gnadgnaoh.xes2ray.MainActivity
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.Text

/** What the app tells while its screens are closed. */
class Notices(private val context: Context) {
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val channels = HashSet<String>()

    /** The app, as a tap on something of ours opens it. */
    val app: PendingIntent get() = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    /** The proxy has stopped, and what this means for apps. */
    fun problem(reason: String, blocks: Boolean): Notification {
        val text = here(
            if (blocks) {
                Text("Apps have no internet until it works again.", "Các app tạm thời không có mạng cho tới khi proxy chạy lại.")
            } else {
                Text("Apps now use the network directly.", "Các app đang dùng mạng trực tiếp, không qua proxy.")
            },
        )
        return notice("problems", Text("Problems", "Sự cố"), NotificationManager.IMPORTANCE_HIGH, Text("The proxy has stopped", "Proxy đã dừng"))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$text\n$reason"))
            .setAutoCancel(true)
            .build()
    }

    /** Android wants to have something to show for a service that is needed although there is no VPN. */
    fun state(title: Text): Notification =
        notice("state", Text("State of the VPN", "Trạng thái VPN"), NotificationManager.IMPORTANCE_LOW, title).setOngoing(true).build()

    private fun notice(channel: String, name: Text, importance: Int, title: Text): NotificationCompat.Builder {
        if (channels.add(channel)) {
            manager.createNotificationChannel(NotificationChannel(channel, here(name), importance))
        }
        return NotificationCompat.Builder(context, channel).setSmallIcon(R.drawable.ic_tile).setContentTitle(here(title)).setContentIntent(app)
    }

    private fun here(text: Text) = text.get(context.resources.configuration.locales[0].language == "vi")

    companion object {
        /** Numbers of the notifications. */
        const val PROBLEM = 1
        const val STATE = 2
    }
}
