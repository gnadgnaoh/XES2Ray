package io.github.gnadgnaoh.xes2ray.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.provider.Settings.ACTION_VPN_SETTINGS
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.CreateDocument
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.config.CoreConfig
import io.github.gnadgnaoh.xes2ray.core.model.AppFilter
import io.github.gnadgnaoh.xes2ray.core.model.Auto
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Networks
import io.github.gnadgnaoh.xes2ray.core.model.OtherVpn
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown
import io.github.gnadgnaoh.xes2ray.core.model.toBackup
import io.github.gnadgnaoh.xes2ray.data.News
import io.github.gnadgnaoh.xes2ray.system.network
import io.github.gnadgnaoh.xes2ray.system.provider
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Changes the settings of the user. */
fun Model.set(change: Settings.() -> Settings) = store.change { it.copy(settings = it.settings.change()) }

@Composable
fun SettingsPage(model: Model, library: Library, go: (Place) -> Unit) {
    val settings = library.settings
    val withVpn = rememberVpnPermission(model)
    val context = LocalContext.current
    val provider = remember { context.network?.let(context::provider) }
    val scroll = TopAppBarDefaults.pinnedScrollBehavior()
    Scaffold(
        Modifier.nestedScroll(scroll.nestedScrollConnection),
        topBar = { TopAppBar({ Text(t("Settings", "Cài đặt")) }, colors = barColors, scrollBehavior = scroll) },
        containerColor = pageColor,
    ) { padding ->
        Contents(padding) {
            Group(t("Proxy", "Proxy")) {
                ChoiceEntry(t("Mode", "Chế độ"), R.drawable.ic_vpn, modes(), settings.mode) {
                    // What is off need not bother anybody before it is switched on.
                    val isOn = model.proxy.state.value.shows(library.on)
                    if (it.needsRoot || !isOn) model.proxy.use(it) else withVpn { model.proxy.use(it) }
                }
                if (library.servers.size > 1 || settings.standIns) {
                    SwitchEntry(
                        t("Stand-in servers", "Tự chuyển máy chủ"),
                        t(
                            "While the chosen server does not work, the next one in the list that does takes its place. It may use data that you pay for.",
                            "Khi máy chủ đang chọn bị lỗi, app dùng tạm máy kế tiếp trong danh sách còn chạy được. Máy đó có thể bị tính cước data.",
                        ),
                        R.drawable.ic_servers, settings.standIns,
                    ) { model.set { copy(standIns = it) } }
                }
                ChoiceEntry(t("Networks", "Mạng áp dụng"), R.drawable.ic_wifi, networks(), settings.networks) { model.set { copy(networks = it) } }
                // Without root only apps that may know where the phone is hear the name of the Wi-Fi.
                if (settings.mode.needsRoot && settings.networks != Networks.Mobile) {
                    val state by model.proxy.state.collectAsStateWithLifecycle()
                    DirectWifi(settings.directWifi, state.status?.wifi) { model.set { copy(directWifi = it) } }
                }
                Entry(t("For each network", "Theo từng mạng"), networksText(library), R.drawable.ic_tune) { go(Place.Networks) }
                Entry(t("Apps", "Ứng dụng"), appsText(settings), R.drawable.ic_apps) { go(Place.Apps) }
                SwitchEntry(
                    t("Shared connection", "Mạng chia sẻ"),
                    if (settings.mode.needsRoot) {
                        t("Devices on the hotspot, USB or Bluetooth of this phone use the proxy, too", "Thiết bị dùng điểm phát sóng, USB hoặc Bluetooth của máy này cũng đi qua proxy")
                    } else {
                        t("Android does not let them into a VPN. This needs a mode with root.", "Android không cho các thiết bị đó vào VPN. Cần một chế độ có root.")
                    },
                    R.drawable.ic_hotspot, settings.hotspot && settings.mode.needsRoot, settings.mode.needsRoot,
                ) { model.set { copy(hotspot = it) } }
                SwitchEntry(
                    t("Start with the phone", "Tự bật khi khởi động"), t("If it was on before", "Nếu trước đó đang bật"),
                    R.drawable.ic_power, settings.autostart,
                ) { model.set { copy(autostart = it) } }
                if (settings.mode.needsRoot) {
                    // Bpf2socks has the connections of apps before Android looks for a VPN.
                    if (settings.mode != Mode.Bpf2socks) {
                        ChoiceEntry(t("With another VPN", "Khi có VPN khác"), R.drawable.ic_vpn, otherVpns(), settings.otherVpn) { model.set { copy(otherVpn = it) } }
                    }
                } else {
                    AlwaysOn()
                }
            }
            Group(t("Traffic", "Lưu lượng")) {
                Entry(t("Rules", "Quy tắc"), rulesText(settings), R.drawable.ic_rules) { go(Place.Rules) }
                // With private DNS apps ask its provider for names, not the servers in here.
                if (provider == null) Entry("DNS", settings.dns.remote.ifEmpty { CoreConfig.USUAL_DNS }.joinToString { it.removePrefix("tcp://") }, R.drawable.ic_web) { go(Place.Dns) }
                ChoiceEntry(
                    t("QUIC in apps", "QUIC trong app"), R.drawable.ic_bolt,
                    listOf(
                        Choice(Auto.Auto, t("Automatic", "Tự động"), t("Refused if the server is reached over TCP, where it would be slow", "Chặn khi máy chủ chạy trên TCP, vì khi đó QUIC sẽ chậm")),
                        Choice(Auto.On, t("Allow", "Cho phép")),
                        Choice(Auto.Off, t("Refuse", "Chặn"), t("Apps then use TCP", "App sẽ chuyển sang TCP")),
                    ),
                    settings.quic,
                ) { model.set { copy(quic = it) } }
                ChoiceEntry(
                    "IPv6", R.drawable.ic_link,
                    listOf(
                        Choice(Auto.Auto, t("Automatic", "Tự động"), t("On if the server can reach IPv6 addresses. Testing the server finds that out.", "Bật nếu máy chủ ra được IPv6. App biết điều này khi thử máy chủ.")),
                        Choice(Auto.On, t("On", "Bật")),
                        Choice(Auto.Off, t("Off", "Tắt")),
                    ),
                    settings.ipv6,
                ) { model.set { copy(ipv6 = it) } }
                SwitchEntry(
                    t("Notifications go directly", "Thông báo đi thẳng"),
                    t(
                        "Keeps Google's push connection out of the proxy, which saves battery. On networks that do not let it through it uses the server.",
                        "Kết nối nhận thông báo của Google không đi qua proxy, đỡ hao pin. Mạng nào chặn nó thì nó tự đi qua máy chủ.",
                    ),
                    R.drawable.ic_notifications, settings.pushDirect,
                ) { model.set { copy(pushDirect = it) } }
                ChoiceEntry(
                    t("If the proxy fails", "Khi proxy bị lỗi"), R.drawable.ic_lock,
                    listOf(
                        Choice(WhenDown.Direct, t("Apps go directly", "App đi thẳng"), t("The internet goes on working", "Vẫn có mạng để dùng")),
                        Choice(WhenDown.Block, t("Apps have no internet", "App mất mạng"), t("Nothing leaves without the proxy", "Không có gì đi ra ngoài proxy")),
                    ),
                    settings.whenDown,
                ) { model.set { copy(whenDown = it) } }
            }
            Group(t("App", "Ứng dụng này")) {
                Entry(t("Log", "Nhật ký"), t("What happens in the proxy", "Những gì diễn ra trong proxy"), R.drawable.ic_log) { go(Place.Log) }
                Backups(model, library)
                Entry(t("About", "Giới thiệu"), t("Versions and licences", "Phiên bản và giấy phép"), R.drawable.ic_info) { go(Place.About) }
            }
        }
    }
}

/** The [names] of networks that do without the proxy, and of the one the phone is in. */
@Composable
private fun DirectWifi(names: Set<String>, current: String?, set: (Set<String>) -> Unit) {
    var isOpen by rememberSaveable { mutableStateOf(false) }
    Entry(t("Wi-Fi without the proxy", "Wi-Fi không dùng proxy"), names.joinToString().ifEmpty { t("None", "Không có") }, R.drawable.ic_direct) { isOpen = true }
    if (!isOpen) return
    var text by rememberSaveable { mutableStateOf(names.joinToString("\n")) }
    val typed = text.lines().filter { it.isNotBlank() }.toSet()
    AlertDialog(
        { isOpen = false },
        confirmButton = { TextButton({ isOpen = false; set(typed) }) { Text(t("Save", "Lưu")) } },
        dismissButton = { TextButton({ isOpen = false }) { Text(t("Cancel", "Hủy")) } },
        title = { Text(t("Wi-Fi without the proxy", "Wi-Fi không dùng proxy")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(t("In these networks apps go directly, for example at home.", "Ở các mạng này app đi thẳng, ví dụ Wi-Fi ở nhà."))
                OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), label = { Text(t("One name per line", "Mỗi dòng một tên")) }, minLines = 3)
                if (current != null && current !in typed) {
                    TextButton({ text = (typed + current).joinToString("\n") }) { Text(t("Add $current", "Thêm $current")) }
                }
            }
        },
    )
}

/** Puts everything the user has set up into a file, and brings it back. */
@Composable
private fun Backups(model: Model, library: Library) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    fun work(action: () -> Unit) {
        scope.launch {
            try {
                withContext(Dispatchers.IO) { action() }
            } catch (e: IOException) {
                model.tell(News(Text("That file does not work", "Không dùng được tệp đó"), listOf(Text(e.toString(), e.toString()))))
            }
        }
    }
    val save = rememberLauncherForActivityResult(CreateDocument("application/json")) { place ->
        if (place != null) {
            work {
                context.contentResolver.openOutputStream(place, "wt")?.use { it.write(library.toBackup().encodeToByteArray()) }
                model.tell(News(Text("The backup is saved", "Đã lưu bản sao lưu")))
            }
        }
    }
    val load = rememberLauncherForActivityResult(OpenDocument()) { place ->
        if (place != null) {
            work { context.contentResolver.openInputStream(place)?.use { model.restore(it.readBytes().decodeToString()) } }
        }
    }
    Entry(
        t("Back up", "Sao lưu"),
        t("Servers and settings in one file. Whoever has it can use your servers.", "Máy chủ và cài đặt vào một tệp. Ai có tệp này đều dùng được máy chủ của bạn."),
        R.drawable.ic_down,
    ) { save.launch("XES2Ray.json") }
    Entry(t("Restore", "Khôi phục"), t("Replaces what is here with what is in the file", "Thay những gì đang có bằng nội dung trong tệp"), R.drawable.ic_up) { load.launch(arrayOf("*/*")) }
}

@Composable
private fun AlwaysOn() {
    val context = LocalContext.current
    Entry(
        t("Always-on VPN", "VPN luôn bật"),
        t("In the settings of Android. It can also block everything outside of the VPN.", "Nằm trong cài đặt của Android, có thể chặn mọi kết nối ngoài VPN."),
        R.drawable.ic_settings,
    ) {
        context.open(ACTION_VPN_SETTINGS)
    }
}

/** Shows a page in the settings of Android. */
fun Context.open(page: String) = try {
    startActivity(Intent(page))
} catch (_: ActivityNotFoundException) {
    // Nobody has seen such a phone yet.
}

@Composable
private fun modes() = listOf(
    Choice(Mode.Tproxy, nameOf(Mode.Tproxy), t("Fits almost every phone. The kernel hands connections to the core unchanged.", "Hợp với hầu hết điện thoại. Nhân Linux giao thẳng kết nối cho lõi.")),
    Choice(
        Mode.Redirect, nameOf(Mode.Redirect),
        t("TCP takes the way that every kernel has known for long, the rest uses TPROXY. For phones where TPROXY loses TCP connections.", "TCP đi theo cách cũ mà nhân nào cũng có, phần còn lại dùng TPROXY. Dành cho máy mà TPROXY làm rớt kết nối TCP."),
    ),
    Choice(
        Mode.Tun, nameOf(Mode.Tun),
        t(
            "Packets go through a virtual network card, where the core reads them. For kernels without TPROXY. Needs a little more power.",
            "Gói tin đi qua một card mạng ảo, lõi tự đọc từng gói ở đó. Dành cho nhân không có TPROXY. Tốn pin hơn một chút.",
        ),
    ),
    Choice(
        Mode.Bpf2socks, nameOf(Mode.Bpf2socks),
        t("Without firewall rules, through BPF. Needs Linux 5.2, or an older kernel with these parts added.", "Không dùng luật tường lửa mà dùng BPF. Cần nhân Linux 5.2 trở lên, hoặc nhân cũ đã được bổ sung."),
    ),
    Choice(Mode.Vpn, nameOf(Mode.Vpn), t("The only one without root. Android shows a key while it is on.", "Chế độ duy nhất không cần root. Android hiện biểu tượng chìa khóa khi đang bật.")),
)

@Composable
private fun otherVpns() = listOf(
    Choice(
        OtherVpn.Through, nameOf(OtherVpn.Through),
        t(
            "Apps use the VPN, and the VPN reaches its server through XES2Ray. The server here has to let UDP through.",
            "App dùng VPN, còn VPN nối tới máy chủ của nó qua XES2Ray. Máy chủ ở đây phải cho UDP đi qua.",
        ),
    ),
    Choice(
        OtherVpn.Yield, nameOf(OtherVpn.Yield),
        t("Apps use the VPN, which connects directly. It may use data that you pay for.", "App dùng VPN, và VPN đi thẳng ra mạng nên có thể bị tính cước data."),
    ),
    Choice(
        OtherVpn.Before, nameOf(OtherVpn.Before),
        t("Apps use XES2Ray. Only those that you let go directly use the VPN.", "App dùng XES2Ray. Chỉ app bạn cho đi thẳng mới dùng VPN."),
    ),
)

@Composable
fun nameOf(way: OtherVpn): String = when (way) {
    OtherVpn.Through -> t("VPN through XES2Ray", "VPN đi qua XES2Ray")
    OtherVpn.Yield -> t("VPN on its own", "Nhường VPN")
    OtherVpn.Before -> t("XES2Ray first", "XES2Ray trước")
}

@Composable
private fun networks() = listOf(
    Choice(Networks.All, t("All networks", "Mọi mạng")),
    Choice(Networks.Wifi, t("Only Wi-Fi", "Chỉ Wi-Fi")),
    Choice(Networks.Mobile, t("Only mobile data", "Chỉ dữ liệu di động")),
)

@Composable
private fun appsText(settings: Settings): String {
    val count = settings.apps.size
    return when {
        settings.appFilter == AppFilter.Include -> t("Only $count chosen", "Chỉ $count app được chọn")
        count == 0 -> t("All", "Tất cả")
        else -> t("All except $count", "Tất cả, trừ $count app")
    }
}

@Composable
private fun rulesText(settings: Settings): String {
    val count = settings.rules.count { it.enabled }
    return if (count == 0) t("Everything uses the proxy", "Tất cả đi qua proxy") else t("$count in use", "Đang dùng $count quy tắc")
}
