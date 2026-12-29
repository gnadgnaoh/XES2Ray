package io.github.gnadgnaoh.xes2ray

import android.Manifest
import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.os.Looper
import android.os.SystemClock
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.test.core.app.ApplicationProvider
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import com.github.takahirom.roborazzi.ExperimentalRoborazziApi
import com.github.takahirom.roborazzi.captureScreenRoboImage
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.check.Check
import io.github.gnadgnaoh.xes2ray.core.check.CoreProgram
import io.github.gnadgnaoh.xes2ray.core.daemon.Status
import io.github.gnadgnaoh.xes2ray.core.daemon.Traffic
import io.github.gnadgnaoh.xes2ray.core.link.VlessLink
import io.github.gnadgnaoh.xes2ray.core.model.Auto
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.LogLevel
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.OtherVpn
import io.github.gnadgnaoh.xes2ray.core.model.Route
import io.github.gnadgnaoh.xes2ray.core.model.Rule
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.model.Special
import io.github.gnadgnaoh.xes2ray.core.model.Subscription
import io.github.gnadgnaoh.xes2ray.core.model.toBackup
import io.github.gnadgnaoh.xes2ray.data.isNewerThan
import io.github.gnadgnaoh.xes2ray.proxy.FakeDaemon
import io.github.gnadgnaoh.xes2ray.system.isShutOut
import io.github.gnadgnaoh.xes2ray.ui.Screens
import io.github.gnadgnaoh.xes2ray.ui.Theme
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowVpnService
import org.robolectric.util.ReflectionHelpers
import org.robolectric.util.ReflectionHelpers.ClassParameter

/** Draws the screens on this computer. The pictures are in `app/build/screens`. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [37], qualifiers = "vi-w411dp-h891dp-xhdpi", application = Application::class)
class ScreensTest {
    @get:org.junit.Rule val compose = createComposeRule()

    private val phone = ApplicationProvider.getApplicationContext<Application>()
    private val directory = kotlin.io.path.createTempDirectory("screens").toFile()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val daemon = FakeDaemon()
    private val model = Model(directory, directory, CoreProgram(File("/nothing")), scope, isShutOut = phone::isShutOut, vpn = { daemon.call() }) { daemon.call() }

    @After
    fun stop() {
        scope.cancel()
        directory.deleteRecursively()
    }

    private fun show(change: (Library) -> Library = { it }) {
        compose.setContent { Theme { Screens(model) } }
        until { model.store.library.value != null }
        compose.runOnUiThread { model.store.change(change) }
    }

    private fun until(holds: () -> Boolean) = compose.waitUntil(5000) {
        shadowOf(Looper.getMainLooper()).idle()
        holds()
    }

    @OptIn(ExperimentalRoborazziApi::class)
    private fun picture(name: String) {
        compose.waitForIdle()
        captureScreenRoboImage("build/screens/$name.png")
    }

    private fun Library.withServers(): Library {
        val links = listOf(
            "vless://$ID@a.example.com:443?type=xhttp&security=reality&pbk=x&sni=b.example.com&flow=xtls-rprx-vision#Singapore 1",
            "vless://$ID@b.example.com:443?type=ws&security=tls#Hà Nội",
        )
        return plus(links.map(VlessLink::read)).let { it.copy(checks = mapOf(it.servers[0].id to Check(1, opening = 320, delay = 45, country = "SG", ipv6 = true))) }
    }

    @Test
    fun `home without a server`() {
        show()
        picture("home-empty")
    }

    @Test
    fun `home while it is on`() {
        daemon.example = Status(Status.State.On, since = SystemClock.elapsedRealtime() - 4_523_000, device = "wlan0", kind = Status.Kind.Wifi)
        daemon.traffic = Traffic(23_456_789, 345_678_901)
        show { it.withServers() }
        picture("home-off")
        compose.runOnUiThread {
            model.proxy.enter()
            model.proxy.switch(true)
        }
        until { model.proxy.state.value.run { isOn && wanted == null } }
        daemon.traffic = Traffic(23_556_789, 347_678_901)
        compose.mainClock.advanceTimeBy(1500)
        picture("home-on")
    }

    @Test
    fun `home tells which server stands in`() {
        daemon.example = Status(Status.State.On, device = "wlan0", kind = Status.Kind.Mobile)
        show { it.withServers().run { copy(settings = settings.copy(standIns = true)) } }
        val (first, second) = model.store.library.value!!.servers.map { it.id }
        daemon.traffic = Traffic(1, 5, server = first)
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { model.proxy.state.value.run { isOn && wanted == null } }
        compose.mainClock.advanceTimeBy(1500)
        compose.onNodeWithText("Đang dùng tạm", substring = true).assertDoesNotExist()
        daemon.traffic = Traffic(2, 6, server = second)
        compose.mainClock.advanceTimeBy(1500)
        until { compose.onAllNodesWithText("Đang dùng tạm Hà Nội").fetchSemanticsNodes().isNotEmpty() }
        picture("home-stand-in")
        open("Đang dùng tạm Hà Nội")
        until { model.store.library.value!!.selected == second }
    }

    @Test
    fun `the user decides who stands in`() {
        show { it.withServers() }
        open("Cài đặt", "Tự chuyển máy chủ")
        until { model.store.library.value!!.standIns.size == 1 }
        open("Máy chủ")
        compose.onNodeWithContentDescription("Tùy chọn của Hà Nội").performClick()
        open("Sửa", "Được thay tạm cho máy khác")
        picture("editor-stand-in")
        open("Lưu")
        until { model.store.library.value!!.standIns.isEmpty() }
        until { compose.onAllNodesWithText("không thay máy khác", substring = true).fetchSemanticsNodes().isNotEmpty() }
    }

    @Test
    fun `home tells that private dns does not answer`() {
        daemon.example = Status(Status.State.On, device = "wlan0", kind = Status.Kind.Wifi, silentProvider = "dns.example.com")
        show { it.withServers() }
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { model.proxy.state.value.run { isOn && wanted == null } }
        picture("home-silent-provider")
        open("Mở cài đặt")
        assertEquals(android.provider.Settings.ACTION_WIRELESS_SETTINGS, shadowOf(phone).nextStartedActivity.action)
    }

    @Test
    fun `home tells that it waits for the sim card`() {
        val words = "Android does not tell yet which SIM card this network belongs to"
        daemon.example = Status(Status.State.Down, device = "rmnet0", kind = Status.Kind.Mobile, problem = words)
        show { it.withServers() }
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { model.proxy.state.value.run { status?.problem != null && wanted == null } }
        picture("home-waits-for-sim")
        compose.onNodeWithText("Đang chờ nhận SIM").assertExists()
        compose.onNodeWithText("Proxy đã dừng").assertDoesNotExist()
        open("Mở nhật ký")
        compose.onNodeWithText("Báo cáo lỗi").assertExists()
    }

    @Test
    fun `home tells that the core has made a mistake`() {
        daemon.example = Status(Status.State.On, mistake = "src/flow.rs:12: index out of bounds")
        show { it.withServers() }
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { model.proxy.state.value.run { isOn && wanted == null } }
        picture("home-mistake")
        compose.onNodeWithContentDescription("Đóng").performClick()
        compose.onNodeWithText("vừa gặp lỗi", substring = true).assertDoesNotExist()
    }

    @Test
    fun `home asks for a report when the core fails`() {
        val words = "XES2Ray Core ended with signal: 11 (SIGSEGV)"
        daemon.refuses = words
        show { Library().plus(listOf(VlessLink.read("vless://$ID@a.example.com:443?security=tls#${words.replace(" ", "%20")}"))) }
        compose.runOnUiThread { model.proxy.switch(true) }
        until { model.proxy.state.value.run { wanted == null && problem != null } }
        picture("home-core-failed")
        compose.onNodeWithText("gửi báo cáo lỗi", substring = true).assertExists()
        open("Mở nhật ký")
        compose.onNodeWithText("Báo cáo lỗi").assertExists()
    }

    @Test
    fun `home tells why it is not on`() {
        show { it.withServers() }
        fun fail(reason: () -> Unit) {
            compose.runOnUiThread {
                reason()
                model.proxy.switch(true)
            }
            until { model.proxy.state.value.run { wanted == null && problem != null } }
        }
        fail { daemon.failure = "none" }
        picture("home-no-root")
        fail {
            daemon.failure = null
            daemon.refuses = "ignores bpf2socks"
            model.store.change { Library().plus(listOf(VlessLink.read("vless://$ID@a.example.com:443?security=tls#ignores%20bpf2socks"))) }
        }
        compose.onNodeWithText("khởi động lại máy", substring = true).assertExists()
        fail {
            daemon.refuses = "Wrong"
            model.store.change { Library().plus(listOf(VlessLink.read("vless://$ID@a.example.com:443?security=reality&sni=b.example.com#Wrong"))) }
        }
        picture("home-wrong-server")
        open("Sửa máy chủ")
        compose.onNodeWithText("vless://", substring = true).assertDoesNotExist()
        compose.onNodeWithText("a.example.com").assertExists()
    }

    @Test
    fun `home tells that the kernel needs another mode`() {
        daemon.impossible = setOf("tproxy", "redirect")
        show { it.withServers() }
        compose.runOnUiThread { model.proxy.switch(true) }
        until { model.proxy.state.value.run { wanted == null && replaced != null } }
        compose.onNodeWithText("Đang dùng TUN").assertExists()
        picture("home-other-mode")
    }

    @Test
    fun `settings without root`() {
        show { it.withServers().copy(settings = Settings(mode = Mode.Vpn, hotspot = true)) }
        open("Cài đặt")
        picture("settings-vpn")
        open("Chế độ")
        picture("settings-mode")
    }

    @Test
    fun `before the proxy moves to the VPN Android has to agree`() {
        show { it.withServers() }
        compose.runOnUiThread {
            model.proxy.enter()
            model.proxy.switch(true)
        }
        until { model.proxy.state.value.run { isOn && wanted == null } }
        // The daemon knows better than the app what is on.
        compose.runOnUiThread { model.store.change { it.copy(on = false) } }
        ShadowVpnService.setPrepareResult(Intent("ask"))
        open("Cài đặt", "Chế độ", "VPN")
        assertEquals("ask", shadowOf(phone).nextStartedActivity?.action)
        assertEquals(Mode.Tproxy, model.store.library.value!!.settings.mode)
    }

    @Test
    fun `a server at home takes a permission`() {
        show { it.withServers().plus(listOf(VlessLink.read("vless://$ID@192.168.1.5:443?type=ws&security=tls#Nhà"))) }
        val home = model.store.library.value!!.servers.last().id
        open("Máy chủ")
        compose.onNodeWithContentDescription("Thử tất cả").performClick()
        val activity = compose.runOnIdle { ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED).single() }
        val question = shadowOf(activity).lastRequestedPermission
        assertEquals(listOf(Manifest.permission.ACCESS_LOCAL_NETWORK), question.requestedPermissions.toList())
        fun problems() = model.store.library.value!!.run { servers.map { checks[it.id]?.problem?.vi } }
        assertEquals(listOf(null, null, null), problems())
        // The others are tried also after a no.
        compose.runOnUiThread { activity.onRequestPermissionsResult(question.requestCode, question.requestedPermissions, intArrayOf(PackageManager.PERMISSION_DENIED)) }
        until { problems().all { it != null } }
        assertEquals(1, problems().count { "Thiết bị ở gần" in it!! })
        assertTrue("Thiết bị ở gần" in model.store.library.value!!.checks[home]!!.problem!!.vi)
        // Nobody asks again after a yes.
        shadowOf(phone).grantPermissions(Manifest.permission.ACCESS_LOCAL_NETWORK)
        compose.onNodeWithContentDescription("Thử tất cả").performClick()
        until { problems().none { "Thiết bị ở gần" in it.orEmpty() } }
    }

    @Test
    fun `list of servers`() {
        show { library ->
            val subscription = Subscription("s", "Example", "https://example.com/s", System.currentTimeMillis() - 7_300_000, 12_000_000_000, 100_000_000_000, 1798000000000)
            val more = List(6) { VlessLink.read("vless://$ID@c$it.example.com:443?type=grpc&security=tls#Tokyo $it") }
            library.withServers().plus(subscription, more).let {
                val bad = Check(1, problem = Text("Nothing listens there", "Ở địa chỉ và cổng đó không có gì trả lời"))
                it.copy(checks = it.checks + (it.servers[1].id to bad) + (it.servers[3].id to Check(1, opening = 900, delay = 412, country = "JP")))
            }
        }
        compose.onNodeWithText("Máy chủ").performClick()
        picture("servers")
        compose.onNodeWithContentDescription("Thêm máy chủ").performClick()
        picture("servers-add")
    }

    private fun edit(link: String): Server {
        lateinit var server: Server
        show { library -> library.plus(listOf(VlessLink.read(link))).also { server = it.servers.last() } }
        compose.onNodeWithText("Máy chủ").performClick()
        compose.onNodeWithContentDescription("Tùy chọn của ${server.name}").performClick()
        compose.onNodeWithText("Sửa").performClick()
        compose.waitForIdle()
        return server
    }

    @Test
    fun editor() {
        edit("vless://$ID@a.example.com:443?type=xhttp&security=reality&pbk=x&sni=b.example.com&flow=xtls-rprx-vision#Singapore 1")
        picture("editor")
        compose.onNodeWithContentDescription("Sửa dạng JSON").performClick()
        picture("editor-json")
    }

    private fun open(vararg names: String) {
        for (name in names) {
            val hidden = compose.onAllNodes(hasText(name) and hasAnyAncestor(hasScrollAction())).fetchSemanticsNodes().isNotEmpty()
            compose.onNodeWithText(name).apply { if (hidden) performScrollTo() }.performClick()
            compose.waitForIdle()
        }
    }

    @Test
    fun settings() {
        show { it.withServers().copy(settings = Settings(hotspot = true, apps = setOf("a", "b"), rules = listOf(Rule(Route.Direct, domains = listOf("vn"))))) }
        open("Cài đặt")
        picture("settings")
        open("Khi proxy bị lỗi")
        picture("settings-choice")
    }

    @Test
    fun `another VPN can be there, too`() {
        daemon.example = Status(Status.State.On, device = "rmnet0", kind = Status.Kind.Mobile, otherVpn = "tun0")
        show { it.withServers() }
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { compose.onAllNodesWithText("Đang chạy cùng VPN khác: VPN đi qua XES2Ray").fetchSemanticsNodes().isNotEmpty() }
        picture("home-other-vpn")
        open("Cài đặt", "Khi có VPN khác")
        picture("settings-other-vpn")
        open("Nhường VPN")
        until { model.store.library.value!!.settings.otherVpn == OtherVpn.Yield }
    }

    @Test
    fun `another VPN is on its own while the proxy pauses`() {
        daemon.example = Status(Status.State.Paused, device = "wlan0", kind = Status.Kind.Wifi, otherVpn = "tun0")
        show { it.withServers() }
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { compose.onAllNodesWithText("VPN khác đang đi thẳng, không qua XES2Ray").fetchSemanticsNodes().isNotEmpty() }
        assertTrue(compose.onAllNodesWithText("Đang chạy cùng VPN khác", substring = true).fetchSemanticsNodes().isEmpty())
        picture("home-other-vpn-paused")
    }

    @Test
    fun `some networks do without the proxy`() {
        daemon.example = Status(Status.State.On, device = "wlan0", kind = Status.Kind.Wifi, wifi = "Nhà")
        show { it.withServers().copy(settings = Settings(directWifi = setOf("Quán cà phê"))) }
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { model.proxy.state.value.run { isOn && wanted == null } }
        open("Cài đặt", "Wi-Fi không dùng proxy", "Thêm Nhà")
        picture("settings-wifi")
        open("Lưu")
        assertEquals(setOf("Quán cà phê", "Nhà"), model.store.library.value!!.settings.directWifi)
    }

    @Test
    fun `a SIM card can have a server of its own`() {
        show { it.withServers().copy(settings = Settings(mode = Mode.Vpn, specials = listOf(Special("45204", name = "Viettel")))) }
        val (first, second) = model.store.library.value!!.servers.map { it.id }
        open("Cài đặt", "Theo từng mạng", "Máy chủ")
        picture("networks-choice")
        open("Hà Nội")
        fun special() = model.store.library.value!!.settings.specials.single()
        until { special() == Special("45204", name = "Viettel", server = second) }
        open("Chỉ đi qua máy chủ này")
        until { !special().only }
        picture("networks")

        daemon.example = Status(Status.State.On, device = "ccmni2", kind = Status.Kind.Mobile, server = second)
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { model.proxy.state.value.run { isOn && wanted == null } }
        compose.onNodeWithContentDescription("Quay lại").performClick()
        open("Trang chính")
        until { compose.onAllNodesWithText("Mạng này dùng Hà Nội").fetchSemanticsNodes().isNotEmpty() }
        picture("home-special")
        assertEquals(first, model.store.library.value!!.selected)
    }

    @Test
    fun `a backup brings everything back`() {
        show { it.withServers().copy(settings = Settings(quic = Auto.Off, mode = Mode.Redirect)) }
        val before = model.store.library.value!!
        compose.runOnUiThread {
            model.store.change { Library(settings = Settings(mode = Mode.Tproxy), rooted = true) }
            model.restore("{}")
            assertEquals(0, model.store.library.value!!.servers.size)
            model.restore(before.toBackup())
        }
        until { model.store.library.value!!.settings.mode == Mode.Redirect }
        assertEquals(before.copy(checks = emptyMap(), rooted = true), model.store.library.value)
    }

    @Test
    fun `all licences come with it`() {
        show { it }
        open("Cài đặt", "Giới thiệu", "Toàn văn giấy phép")
        until { compose.onAllNodesWithText("GNU GENERAL PUBLIC LICENSE", substring = true).fetchSemanticsNodes().isNotEmpty() }
        picture("licences")
    }

    @Test
    fun `versions are compared by their numbers`() {
        assertTrue("1.10.0".isNewerThan("1.9.9"))
        assertTrue("1.0.1".isNewerThan("1.0"))
        assertFalse("1.0".isNewerThan("1.0.0"))
        assertFalse("0.9".isNewerThan("1.0-beta"))
    }

    @Test
    fun apps() {
        val phone = phone.packageManager
        fun install(name: String, label: String, uid: Int, flags: Int = 0, icon: Boolean = true) {
            val info = PackageInfo().apply {
                packageName = name
                requestedPermissions = arrayOf(Manifest.permission.INTERNET)
                applicationInfo = ApplicationInfo().also {
                    it.packageName = name
                    it.nonLocalizedLabel = label
                    it.uid = uid
                    it.flags = flags
                }
            }
            shadowOf(phone).installPackage(info)
            if (!icon) return
            val main = ComponentName(name, "$name.Main")
            shadowOf(phone).addActivityIfNotPresent(main)
            shadowOf(phone).addIntentFilterForActivity(main, IntentFilter(Intent.ACTION_MAIN).apply { addCategory(Intent.CATEGORY_LAUNCHER) })
        }
        install("com.example.bank", "Ngân hàng", 10101)
        install("com.example.chat", "Ấm chat", 10102)
        install("com.example.chat.plugin", "Phần thêm", 10102, icon = false)
        install("com.example.maps", "Bản đồ", 10103, ApplicationInfo.FLAG_SYSTEM)
        install("com.example.modem", "Modem", 1001, ApplicationInfo.FLAG_SYSTEM, icon = false)
        show { it.copy(settings = Settings(apps = setOf("com.example.maps"))) }
        open("Cài đặt", "Ứng dụng")
        until { compose.onAllNodesWithText("Bản đồ").fetchSemanticsNodes().isNotEmpty() }
        assertEquals(0, compose.onAllNodesWithText("Modem").fetchSemanticsNodes().size)
        compose.onNodeWithText("Ấm chat").performClick()
        picture("apps")
        assertEquals(setOf("com.example.maps", "com.example.chat", "com.example.chat.plugin"), model.store.library.value!!.settings.apps)
    }

    @Test
    fun rules() {
        show { library ->
            val rules = listOf(
                Rule(Route.Direct, "Trang Việt Nam", domains = listOf("vn")), Rule(Route.Block, enabled = false, domains = listOf("ads.example.com", "keyword:tracker")),
                Rule(Route.Proxy, ports = "443", network = "udp"),
            )
            library.copy(settings = Settings(rules = rules))
        }
        open("Cài đặt", "Quy tắc")
        picture("rules")
        open("cổng 443, UDP")
        picture("rule")
        compose.onNodeWithText("Cổng").performTextReplacement("443-80")
        open("Lưu")
        picture("rule-wrong")
        assertEquals("443", model.store.library.value!!.settings.rules[2].ports)
        compose.onNodeWithText("Cổng").performTextReplacement("8443")
        open("Lưu")
        assertEquals("8443", model.store.library.value!!.settings.rules[2].ports)
    }

    @Test
    fun dns() {
        show()
        open("Cài đặt", "DNS")
        picture("dns")
    }

    @Test
    fun `no dns with a provider`() {
        val network = LinkProperties()
        ReflectionHelpers.callInstanceMethod<Unit>(network, "setPrivateDnsServerName", ClassParameter.from(String::class.java, "dns.example.com"))
        phone.getSystemService(ConnectivityManager::class.java).run { shadowOf(this).setLinkProperties(activeNetwork, network) }
        show()
        open("Cài đặt")
        compose.onNodeWithText("Quy tắc").assertExists()
        compose.onNodeWithText("DNS").assertDoesNotExist()
    }

    @Test
    fun log() {
        daemon.example = Status(Status.State.On, device = "wlan0", kind = Status.Kind.Wifi)
        daemon.log = "2026/12/22 14:01:02.123456 [Info] engine: the network is now wlan0\n"
        daemon.coreLog = """
            2026/12/22 14:01:02.223456 [Warning] XES2Ray Core 0.1.0 started
            2026/12/22 14:03:39.000001 from 10.0.0.2:41000 accepted tcp:www.example.org:443 [tproxy -> proxy]
            2026/12/22 14:03:40.000001 [Error] no connection to px-a after 0.1 s: connecting to 203.0.113.5:443: Connection refused (os error 111)
        """.trimIndent() + "\n"
        show { it.withServers() }
        compose.runOnUiThread { model.proxy.enter(); model.proxy.switch(true) }
        until { model.proxy.state.value.isOn }
        compose.onNodeWithContentDescription("Nhật ký").performClick()
        fun has(text: String) = compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty()
        until { has("refused") }
        assertTrue(has("www.example.org") && has("Mức ghi: Tất cả"))
        picture("log")

        compose.onNodeWithText("Chỉ lỗi và cảnh báo").performClick()
        until { !has("www.example.org") }
        assertTrue(has("refused"))
        open("Báo cáo lỗi")
        picture("report")
        open("Hủy", "Mức ghi: Tất cả")
        picture("log-level")
        open("Cảnh báo")
        until { model.store.library.value!!.settings.logLevel == LogLevel.Warning }
        open("Chỉ lỗi và cảnh báo", "Điều khiển")
        until { has("the network is now") }
        assertTrue(!has("refused"))
        picture("log-daemon")
    }

    @Test
    fun about() {
        show()
        open("Cài đặt", "Giới thiệu")
        picture("about")
    }

    private companion object {
        const val ID = "00000000-0000-4000-8000-000000000001"
    }
}
