package io.github.gnadgnaoh.xes2ray

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.os.Looper
import android.service.quicksettings.Tile
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown
import io.github.gnadgnaoh.xes2ray.proxy.FakeDaemon
import io.github.gnadgnaoh.xes2ray.proxy.Partner
import io.github.gnadgnaoh.xes2ray.proxy.ProxyState
import io.github.gnadgnaoh.xes2ray.system.EarlyReceiver
import io.github.gnadgnaoh.xes2ray.system.StartReceiver
import io.github.gnadgnaoh.xes2ray.system.ToggleTile
import io.github.gnadgnaoh.xes2ray.system.note
import io.github.gnadgnaoh.xes2ray.system.writeReport
import io.github.gnadgnaoh.xes2ray.vpn.ProxyVpn
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.lang.reflect.Proxy
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowVpnService
import org.robolectric.util.ReflectionHelpers

class TestApp : App() {
    val daemon = FakeDaemon()
    val daemonForVpn = FakeDaemon()
    val arguments = mutableListOf<String>()

    /** What xes2rayd can tell as root, if there is any. */
    var secrets: String? = null

    override fun daemon(argument: String): Partner {
        synchronized(arguments) { arguments += argument }
        // It starts the daemon and ends.
        return if (argument == "boot") Words("") else daemon.call()
    }

    override fun vpn(start: Boolean) = daemonForVpn.find(start)

    override fun report(root: Boolean) = Words(if (root) secrets ?: throw IOException("no root") else "what everyone may know")
}

/** Says something and ends. */
class Words(text: String) : Partner {
    override val input = ByteArrayInputStream(text.encodeToByteArray())
    override val output = ByteArrayOutputStream()
    override val lastWords = ""
    override fun close() = Unit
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
    fun `a report has everything but what lets others use the server`() {
        val library = Library(listOf(server), "a", rooted = true)
        fun report(library: Library) = app.writeReport(library, ProxyState(problem = "something")).readText()

        note("the tile was touched")
        app.secrets = "the rules of the firewall\nSTART act=VIEW dat=vless://00000000-0000-4000-8000-000000000001@a.example.com:443 \u00e9\n"
        val text = report(library)
        for (part in listOf(BuildConfig.VERSION_NAME, "problem=something", "mode=Tproxy", "a.example.com", "the tile was touched", "the rules of the firewall", "dat=vless://hidden@a.example.com:443 \u00e9\n")) assertTrue(part, part in text)
        assertFalse("00000000-0000-4000-8000-000000000001" in text)

        // Without root there is still something to tell.
        app.secrets = null
        assertTrue(report(library).run { "no root" in this && "what everyone may know" in this })
        assertFalse("no root" in report(library.copy(rooted = false)))
        assertEquals(1, File(app.cacheDir, "reports").list()!!.size)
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
        val tile = Robolectric.setupService(ToggleTile::class.java)
        var opened: PendingIntent? = null
        val android = Class.forName("android.service.quicksettings.IQSService")
        val system = Proxy.newProxyInstance(android.classLoader, arrayOf(android)) { _, method, arguments ->
            if (method.name == "startActivity") opened = arguments[1] as PendingIntent
            null
        }
        ReflectionHelpers.setField(tile, "mService", system)
        val vpn = Settings(mode = Mode.Vpn)
        ShadowVpnService.setPrepareResult(Intent("ask"))
        fun click() {
            tile.onClick()
            until("the app is open") { opened != null }
            assertEquals(MainActivity::class.java.name, shadowOf(opened).savedIntent.component!!.className)
            opened = null
        }
        // Nothing has been read yet.
        click()
        for (library in listOf(Library(rooted = true), Library(listOf(server), "a"), Library(listOf(server), "a", settings = vpn))) {
            change { library }
            click()
        }
        ShadowVpnService.setPrepareResult(null)
        tile.onClick()
        until("on") { app.daemonForVpn.asked == listOf("start") }
        assertEquals(0, app.daemon.calls)
        assertNull(opened)
    }

    @Test
    fun `the daemon goes on after a restart`() {
        change { Library(listOf(server), "a", on = true) }
        app.sendBroadcast(Intent(app, StartReceiver::class.java).setAction(Intent.ACTION_BOOT_COMPLETED))
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(emptyList<String>(), app.arguments)
        change { it.copy(rooted = true) }
        app.sendBroadcast(Intent(app, StartReceiver::class.java).setAction(Intent.ACTION_BOOT_COMPLETED))
        until("it is called") { app.arguments == listOf("boot") }
        // Off, as it does not start by itself.
        assertEquals(false, app.model.store.library.value?.on)
    }

    @Test
    fun `the daemon knows best if only Android has started again`() {
        change { Library(listOf(server), "a", rooted = true) }
        app.model.proxy.enter()
        until("it talks") { app.model.proxy.state.value.status != null }
        app.daemon.goOn()
        until("on") { app.model.store.library.value?.on == true }
        app.sendBroadcast(Intent(app, StartReceiver::class.java).setAction(Intent.ACTION_BOOT_COMPLETED))
        until("it is called") { "boot" in app.arguments }
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(true, app.model.store.library.value?.on)
    }

    @Test
    fun `the daemon goes on before the phone is unlocked`() {
        // Robolectric has no other process for it.
        val ends = AtomicInteger()
        EarlyReceiver.leave = { ends.incrementAndGet() }
        fun starts(): Boolean {
            app.arguments.clear()
            val before = ends.get()
            app.sendBroadcast(Intent(app, EarlyReceiver::class.java).setAction(Intent.ACTION_LOCKED_BOOT_COMPLETED))
            until("its process has ended") { ends.get() > before }
            return app.arguments == listOf("boot")
        }
        change { Library(listOf(server), "a", settings = Settings(autostart = true), on = true, rooted = true) }
        until("it starts") { starts() }
        change { it.copy(settings = it.settings.copy(autostart = false)) }
        until("it does not start by itself any more") { !starts() }
        change { it.copy(settings = Settings(autostart = true, mode = Mode.Vpn)) }
        Thread.sleep(100)
        assertFalse(starts())
    }

    @Test
    fun `the VPN goes on after a restart`() {
        val settings = Settings(mode = Mode.Vpn, autostart = true)
        val restart = Intent(app, StartReceiver::class.java).setAction(Intent.ACTION_BOOT_COMPLETED)
        change { Library(listOf(server), "a", settings = settings, on = true) }
        ShadowVpnService.setPrepareResult(null)
        app.sendBroadcast(restart)
        until("the service has started") { shadowOf(app).nextStartedService?.component?.className == ProxyVpn::class.java.name }
        // It does not without the setting, or if the user does not allow it any more.
        change { it.copy(settings = settings.copy(autostart = false)) }
        app.sendBroadcast(restart)
        until("off") { app.model.store.library.value?.on == false }
        change { it.copy(settings = settings, on = true) }
        ShadowVpnService.setPrepareResult(Intent("ask"))
        app.sendBroadcast(restart)
        until("off again") { app.model.store.library.value?.on == false }
        assertNull(shadowOf(app).nextStartedService)
        assertEquals(emptyList<String>(), app.arguments)
    }

    @Test
    fun `a problem is told`() {
        shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        change { it.copy(settings = Settings(whenDown = WhenDown.Block)) }
        app.sendBroadcast(Intent(app, ProblemReceiver::class.java).putExtra("problem", "XES2Ray Core has ended"))
        val notifications = shadowOf(app.getSystemService(NotificationManager::class.java))
        until("a notification") { notifications.size() == 1 }
        val text = notifications.allNotifications.single().extras.getCharSequence(Notification.EXTRA_BIG_TEXT).toString()
        assertTrue(text, text.startsWith("Apps have no internet") && text.endsWith("XES2Ray Core has ended"))
        ProblemReceiver.dismiss(app)
        assertEquals(0, notifications.size())
    }
}
