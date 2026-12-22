package io.github.gnadgnaoh.xes2ray

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.os.Looper
import android.service.quicksettings.Tile
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown
import io.github.gnadgnaoh.xes2ray.proxy.FakeDaemon
import io.github.gnadgnaoh.xes2ray.proxy.Partner
import io.github.gnadgnaoh.xes2ray.system.StartReceiver
import io.github.gnadgnaoh.xes2ray.system.ToggleTile
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers

class TestApp : App() {
    val daemon = FakeDaemon()
    val arguments = mutableListOf<String>()

    override fun daemon(argument: String): Partner {
        synchronized(arguments) { arguments += argument }
        return daemon.call()
    }
}

/** What Android starts without the user opening the app. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37], application = TestApp::class, qualifiers = "en")
class SystemTest {
    private val app = RuntimeEnvironment.getApplication() as TestApp
    private val server = Server("a", "A", VlessLink.read("vless://00000000-0000-4000-8000-000000000001@a.example.com:443?security=tls").outbound)

    private fun until(what: String, holds: () -> Boolean) {
        repeat(300) {
            shadowOf(Looper.getMainLooper()).idle()
            if (holds()) return
            Thread.sleep(10)
        }
        throw AssertionError(what)
    }

    private fun change(change: (Library) -> Library) {
        until("the library is there") { app.model.store.library.value != null }
        app.model.store.change(change)
    }

    @Test
    fun `the tile switches the proxy`() {
        change { Library(listOf(server), "a", rooted = true) }
        val tile = Robolectric.setupService(ToggleTile::class.java)
        tile.onStartListening()
        until("off") { tile.qsTile.state == Tile.STATE_INACTIVE && tile.qsTile.subtitle == "A" }
        tile.onClick()
        until("on") { tile.qsTile.state == Tile.STATE_ACTIVE && tile.qsTile.subtitle == "A" }
        assertEquals(listOf("start"), app.daemon.asked)
        tile.onClick()
        until("off again") { tile.qsTile.state == Tile.STATE_INACTIVE && tile.qsTile.subtitle == "A" }
        assertEquals(listOf("ctl"), app.arguments)
    }

    @Test
    fun `the tile opens the app if something is missing`() {
        change { Library(rooted = true) }
        val tile = Robolectric.setupService(ToggleTile::class.java)
        var opened: PendingIntent? = null
        val android = Class.forName("android.service.quicksettings.IQSService")
        val system = Proxy.newProxyInstance(android.classLoader, arrayOf(android)) { _, method, arguments ->
            if (method.name == "startActivity") opened = arguments[1] as PendingIntent
            null
        }
        ReflectionHelpers.setField(tile, "mService", system)
        tile.onClick()
        assertEquals(MainActivity::class.java.name, shadowOf(opened).savedIntent.component!!.className)
    }

    @Test
    fun `the daemon goes on after a restart`() {
        change { Library(listOf(server), "a", on = true) }
        app.sendBroadcast(Intent(app, StartReceiver::class.java).setAction(Intent.ACTION_BOOT_COMPLETED))
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(emptyList<String>(), app.arguments)
        change { it.copy(rooted = true) }
        app.sendBroadcast(Intent(app, StartReceiver::class.java).setAction(Intent.ACTION_BOOT_COMPLETED))
        until("off, as it does not start by itself") { app.model.store.library.value?.on == false }
        assertEquals(listOf("boot"), app.arguments)
    }

    @Test
    fun `a problem is told`() {
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        change { it.copy(settings = Settings(whenDown = WhenDown.Block)) }
        app.sendBroadcast(Intent(app, ProblemReceiver::class.java).putExtra("problem", "xray has ended"))
        val notifications = shadowOf(app.getSystemService(NotificationManager::class.java))
        until("a notification") { notifications.size() == 1 }
        val text = notifications.allNotifications.single().extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString()
        assertTrue(text, text.startsWith("Apps have no internet") && text.endsWith("xray has ended"))
        ProblemReceiver.dismiss(app)
        assertEquals(0, notifications.size())
    }
}
