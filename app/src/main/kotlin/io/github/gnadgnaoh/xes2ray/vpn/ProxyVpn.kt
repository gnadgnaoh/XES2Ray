package io.github.gnadgnaoh.xes2ray.vpn

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager.NameNotFoundException
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.LocalSocket
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.net.InetAddress
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.config.CoreConfig
import io.github.gnadgnaoh.xes2ray.core.daemon.Status
import io.github.gnadgnaoh.xes2ray.core.daemon.frame
import io.github.gnadgnaoh.xes2ray.core.daemon.nextFrame
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown
import io.github.gnadgnaoh.xes2ray.core.vpn.Shape
import io.github.gnadgnaoh.xes2ray.core.vpn.VpnWish
import io.github.gnadgnaoh.xes2ray.data.readLibrary
import io.github.gnadgnaoh.xes2ray.proxy.ChildProgram
import io.github.gnadgnaoh.xes2ray.proxy.Refusal
import io.github.gnadgnaoh.xes2ray.system.LookReceiver
import io.github.gnadgnaoh.xes2ray.system.Notices
import io.github.gnadgnaoh.xes2ray.system.planOf
import io.github.gnadgnaoh.xes2ray.system.note
import java.io.DataInputStream
import java.io.File
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject

/**
 * Has a VPN that ends in the core, for phones without root. This is a process of its own, so that the rest
 * of the app need not stay in memory. Its child xes2rayd says when there has to be a VPN, and talks with
 * the screens. The daemon ends when nobody needs it any more, and then so does this service.
 */
class ProxyVpn : VpnService() {
    private val scope = MainScope()
    private val home by lazy { homeIn(this) }
    private val notices by lazy { Notices(this) }
    private lateinit var door: Door
    private lateinit var network: DefaultNetwork
    private lateinit var own: OwnNetwork
    private lateinit var device: Device<ParcelFileDescriptor>
    private lateinit var keeper: Keeper
    private var work: Job? = null
    private var newest = 0

    @Volatile private var state = Status.State.Off

    override fun onCreate() {
        super.onCreate()
        home.mkdirs()
        door = Door(File(home, "vpn.sock"), ::open)
        network = DefaultNetwork(this)
        own = OwnNetwork(this)
        device = Device(::establish, own::awaitEnd)
        val news = network.current.filterNotNull().onEach { own.hurry() }
        val command = listOf("${applicationInfo.nativeLibraryDir}/libxes2rayd.so", "vpn")
        keeper = Keeper({ ChildProgram(command, home) }, news.combine(own.silent, ::describe), ::plan, ::show, ::complain, ::excuse)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, id: Int): Int {
        newest = id
        // Without an intent Android brings back what it had to stop. The screens talk with the daemon.
        val goOn = if (intent == null) readLibrary(filesDir).on else intent.action != BY_SCREENS
        note("the service is called: $intent, flags $flags, number $id. It switches the proxy on: $goOn")
        if (goOn || intent?.getBooleanExtra(SEEN, false) == true) stay(Notices.STATE, notices.state(Text("Switching on…", "Đang bật…")))
        keeper.call(goOn)
        if (work?.isActive != true) {
            work = scope.launch {
                keeper.run()
                note("nobody needs the service any more")
                // There may be one if the daemon has crashed and nobody replaces it.
                device.close()
                stopSelfResult(newest)
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        note("the user or another VPN has ended this one")
        device.close()
        keeper.call(false)
        super.onRevoke()
    }

    override fun onDestroy() {
        note("the service ends")
        super.onDestroy()
        scope.cancel()
        door.close()
        network.close()
        own.close()
        device.close()
        if (state != Status.State.Off) tellScreens()
    }

    private fun plan(): JsonObject {
        val library = readLibrary(filesDir)
        if (library.settings.mode.needsRoot) throw Refusal("the mode of the app is not VPN")
        return AppJson.encodeToJsonElement(planOf(library) ?: throw Refusal("there is no server")).jsonObject
    }

    private fun describe(network: JsonObject, silent: String?) = JsonObject(network + ("silent" to JsonPrimitive(silent)))

    private fun show(status: Status) {
        own.hurry()
        note("$status")
        val before = state
        state = status.state
        if (state == before) return
        when (state) {
            // As long as there is a VPN, Android holds on to this service.
            Status.State.Off, Status.State.On -> stopForeground(STOP_FOREGROUND_REMOVE)
            Status.State.Paused -> stay(Notices.STATE, notices.state(Text("Paused on this network", "Tạm nghỉ ở mạng này")))
            Status.State.Down -> {
                val blocks = readLibrary(filesDir).settings.whenDown == WhenDown.Block
                stay(Notices.PROBLEM, notices.problem(status.problem.orEmpty(), blocks))
            }
        }
        if (state == Status.State.Off || before == Status.State.Off) tellScreens()
    }

    /** Android would soon stop a service without a VPN if it had nothing to show. */
    private fun stay(number: Int, notice: Notification) = try {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(number, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(number, notice)
        }
    } catch (e: RuntimeException) {
        // Newer versions of Android have ever more reasons for this.
        note("Android may stop this service", e)
        Unit
    }

    /** Without a daemon there is no VPN, so nothing is blocked. */
    private fun complain(reason: String) {
        note("the user hears: $reason")
        stopForeground(STOP_FOREGROUND_REMOVE)
        getSystemService(NotificationManager::class.java).notify(Notices.PROBLEM, notices.problem(reason, blocks = false))
    }

    /** The screens hear this instead of the daemon if they wait for it. */
    private suspend fun excuse(reason: String) {
        note("xes2rayd does not start: $reason")
        val told = CompletableDeferred<Unit>()
        val answer = frame(json("event" to "failure", "data" to reason))
        val door = Door(File(home, "ctl.sock")) {
            it.outputStream.write(answer)
            told.complete(Unit)
        }
        door.use { withTimeoutOrNull(PATIENCE) { told.await() } } ?: complain(reason)
    }

    private fun tellScreens() = sendBroadcast(Intent(this, LookReceiver::class.java))

    /** The daemon wants to have a VPN, or none any more. */
    private fun open(client: LocalSocket) {
        val message = nextFrame(DataInputStream(client.inputStream)) ?: return
        note("xes2rayd wants this VPN: $message")
        val open = try {
            // One thing after the other, and nothing any more once this service has ended.
            runBlocking(scope.coroutineContext) { device.of(AppJson.decodeFromJsonElement<VpnWish?>(message)) }
        } catch (e: RuntimeException) {
            note("there is no VPN", e)
            return client.outputStream.write(frame(JsonPrimitive(e.message ?: e.toString())))
        }
        if (open != null) client.setFileDescriptorsForSend(arrayOf(open.fileDescriptor))
        client.outputStream.write(frame(JsonNull))
    }

    private fun establish(wish: VpnWish): ParcelFileDescriptor {
        check(work?.isActive == true) { "the daemon is gone" }
        val shape = Shape(wish.ipv6)
        val vpn = Builder().setSession(getString(R.string.app)).setConfigureIntent(notices.app).setMtu(CoreConfig.MTU).addDnsServer(shape.dns)
        if (wish.ipv6) vpn.addDnsServer("fd86:4242::2")
        for (range in shape.addresses) vpn.addAddress(range.address, range.length)
        if (Build.VERSION.SDK_INT >= 33) {
            vpn.addRoute("0.0.0.0", 0)
            for (range in Shape.NEARBY_RANGES) vpn.excludeRoute(IpPrefix(InetAddress.getByName(range.address), range.length))
            if (wish.ipv6) {
                vpn.addRoute("::", 0)
                for ((addr, len) in listOf("fc00::" to 7, "fe80::" to 10, "ff00::" to 8)) {
                    vpn.excludeRoute(IpPrefix(InetAddress.getByName(addr), len))
                }
            }
        } else {
            for (range in shape.routes) vpn.addRoute(range.address, range.length)
        }
        network.latestNetwork?.let { vpn.setUnderlyingNetworks(arrayOf(it)) }
        if (Build.VERSION.SDK_INT >= 29) vpn.setMetered(false)
        if (wish.onlyApps) {
            // Android takes an empty list for everyone.
            check((wish.apps - packageName).count { isThere { vpn.addAllowedApplication(it) } } > 0) { "no app is chosen" }
        } else {
            // What the core sends must not come back to it.
            for (app in wish.apps + packageName) isThere { vpn.addDisallowedApplication(app) }
        }
        return checkNotNull(vpn.establish()) { "Android does not allow it" }.also {
            note("there is a VPN: $it")
            own.expect()
        }
    }

    /** The user may have removed an app since it was chosen. */
    private fun isThere(action: () -> Unit) = try {
        action()
        true
    } catch (_: NameNotFoundException) {
        false
    }

    companion object {
        /** Action for starting this service from the screens, which then tell the daemon what to do. */
        const val BY_SCREENS = "by-screens"

        /** Extra for starting it while the app is in the background, for which Android wants a notification. */
        const val SEEN = "seen"

        /** In milliseconds. */
        private const val PATIENCE = 3_000L

        /** Where the daemon lives. */
        fun homeIn(context: Context) = File(context.filesDir, "vpn")
    }
}
