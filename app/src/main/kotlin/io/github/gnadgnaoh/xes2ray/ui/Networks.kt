package io.github.gnadgnaoh.xes2ray.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Special
import io.github.gnadgnaoh.xes2ray.system.simCards

/** Another server for each SIM card, and with root for each Wi-Fi. */
@Composable
fun NetworksPage(model: Model, library: Library, back: () -> Unit) {
    val context = LocalContext.current
    val cards = remember { context.simCards().map { Special(carrier = it.carrier, name = it.name) } }
    val state by model.proxy.state.collectAsStateWithLifecycle()
    val here = state.status?.wifi?.let { Special(wifi = it, name = it) }
    val specials = library.settings.specials
    val hasRoot = library.settings.mode.needsRoot
    val shown = (cards + specials + listOfNotNull(here)).distinctBy { it.carrier to it.wifi }.filter { it.wifi.isEmpty() || hasRoot }
    Page(t("For each network", "Theo từng mạng"), back) { padding ->
        Contents(padding) {
            Note(
                t(
                    "When the phone moves to one of these networks, the app changes to its server. All other networks use the chosen server.",
                    "Khi máy chuyển sang một trong các mạng này, app tự đổi sang máy chủ của mạng đó. Các mạng còn lại dùng máy chủ đang chọn.",
                ),
            )
            for (network in shown) {
                val special = specials.find { it.isFor(network) }
                fun set(new: Special?) = model.set {
                    val at = this.specials.indexOfFirst { it.isFor(network) }
                    copy(specials = if (at < 0) this.specials + listOfNotNull(new) else this.specials.flatMapIndexed { i, old -> if (i == at) listOfNotNull(new) else listOf(old) })
                }
                Group(titleOf(network)) {
                    val servers = library.servers.map { Choice<String?>(it.id, it.name) }
                    val gone = special?.server?.takeIf { id -> library.servers.none { it.id == id } }
                    ChoiceEntry(
                        t("Server", "Máy chủ"), R.drawable.ic_servers,
                        listOf(Choice<String?>(null, t("The chosen one", "Máy chủ đang chọn"))) + servers +
                            listOfNotNull(gone?.let { Choice(it, t("Deleted, so the chosen one is used", "Đã bị xóa, nên đang dùng máy chủ đang chọn")) }),
                        special?.server,
                    ) { id -> set(id?.let { (special ?: network).copy(name = network.name, server = it) }) }
                    if (special != null && gone == null) {
                        SwitchEntry(
                            t("Only through this server", "Chỉ đi qua máy chủ này"),
                            t(
                                "If the server fails, apps have no internet, and no other server stands in. Notifications use the server, too. Only apps and rules that you let go directly do so.",
                                "Máy chủ lỗi thì app mất mạng, không đi thẳng và không chuyển sang máy khác. Thông báo cũng đi qua máy chủ. Chỉ còn app và quy tắc mà bạn đã cho đi thẳng là không qua proxy.",
                            ),
                            R.drawable.ic_lock, special.only,
                        ) { set(special.copy(only = it)) }
                    }
                }
            }
            if (cards.isEmpty()) Note(t("There is no SIM card in this phone.", "Không thấy SIM nào trong máy."))
            if (hasRoot && here == null) {
                Note(t("To add a Wi-Fi, connect to it while the proxy is on, and open this page again.", "Muốn thêm một Wi-Fi, hãy kết nối vào nó khi proxy đang bật rồi mở lại trang này."))
            }
            if (!hasRoot) Note(t("Wi-Fi networks can only be told apart in a mode with root.", "Chế độ VPN không phân biệt được từng Wi-Fi, việc đó cần một chế độ có root."))
        }
    }
}

private fun titleOf(network: Special) = if (network.wifi.isEmpty()) "SIM ${network.name}" else "Wi-Fi ${network.wifi}"

@Composable
fun networksText(library: Library): String {
    val names = library.settings.specials.mapNotNull { special -> library.servers.find { it.id == special.server }?.let { "${titleOf(special)}: ${it.name}" } }
    return names.joinToString().ifEmpty { t("The same server everywhere", "Mọi mạng dùng chung một máy chủ") }
}
