package io.github.gnadgnaoh.xes2ray.ui

import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.model.AppFilter
import io.github.gnadgnaoh.xes2ray.core.model.Auto
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.model.Networks
import io.github.gnadgnaoh.xes2ray.core.model.Settings
import io.github.gnadgnaoh.xes2ray.core.model.WhenDown

/** Changes the settings of the user. */
fun Model.set(change: Settings.() -> Settings) = store.change { it.copy(settings = it.settings.change()) }

@Composable
fun SettingsPage(model: Model, library: Library, go: (Place) -> Unit) {
    val settings = library.settings
    val scroll = TopAppBarDefaults.pinnedScrollBehavior()
    Scaffold(
        Modifier.nestedScroll(scroll.nestedScrollConnection),
        topBar = { TopAppBar({ Text(t("Settings", "Cài đặt")) }, colors = barColors, scrollBehavior = scroll) },
        containerColor = pageColor,
    ) { padding ->
        Contents(padding) {
            Group(t("Proxy", "Proxy")) {
                ChoiceEntry(t("Mode", "Chế độ"), R.drawable.ic_vpn, modes(), settings.mode) { model.set { copy(mode = it) } }
                ChoiceEntry(t("Networks", "Mạng áp dụng"), R.drawable.ic_wifi, networks(), settings.networks) { model.set { copy(networks = it) } }
                Entry(t("Apps", "Ứng dụng"), appsText(settings), R.drawable.ic_apps) { go(Place.Apps) }
                SwitchEntry(
                    t("Shared connection", "Mạng chia sẻ"),
                    t("Devices on the hotspot, USB or Bluetooth of this phone use the proxy, too", "Thiết bị dùng điểm phát sóng, USB hoặc Bluetooth của máy này cũng đi qua proxy"),
                    R.drawable.ic_hotspot, settings.hotspot,
                ) { model.set { copy(hotspot = it) } }
                SwitchEntry(
                    t("Start with the phone", "Tự bật khi khởi động"), t("If it was on before", "Nếu trước đó đang bật"),
                    R.drawable.ic_power, settings.autostart,
                ) { model.set { copy(autostart = it) } }
            }
            Group(t("Traffic", "Lưu lượng")) {
                Entry(t("Rules", "Quy tắc"), rulesText(settings), R.drawable.ic_rules) { go(Place.Rules) }
                Entry("DNS", settings.dns.remote.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }.joinToString(), R.drawable.ic_web) { go(Place.Dns) }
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
                    t("Keeps Google's push connection out of the proxy, which saves battery", "Kết nối nhận thông báo của Google không đi qua proxy, đỡ hao pin"),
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
                Entry(t("About", "Giới thiệu"), t("Versions and licences", "Phiên bản và giấy phép"), R.drawable.ic_info) { go(Place.About) }
            }
        }
    }
}

@Composable
private fun modes() = listOf(
    Choice(Mode.Tproxy, nameOf(Mode.Tproxy), t("Fits almost every phone. The kernel hands connections to Xray unchanged.", "Hợp với hầu hết điện thoại. Nhân Linux giao thẳng kết nối cho Xray.")),
    Choice(
        Mode.Bpf2socks, nameOf(Mode.Bpf2socks),
        t("Without firewall rules, through BPF. Needs Linux 5.2, or an older kernel with these parts added.", "Không dùng luật tường lửa mà dùng BPF. Cần nhân Linux 5.2 trở lên, hoặc nhân cũ đã được bổ sung."),
    ),
)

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
