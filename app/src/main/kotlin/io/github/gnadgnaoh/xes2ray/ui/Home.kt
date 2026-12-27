package io.github.gnadgnaoh.xes2ray.ui

import android.Manifest
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.text.format.DateUtils
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.annotation.DrawableRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.CircularWavyProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.check.Check
import io.github.gnadgnaoh.xes2ray.core.daemon.Status
import io.github.gnadgnaoh.xes2ray.core.daemon.Traffic
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Mode
import io.github.gnadgnaoh.xes2ray.core.schema.problemsOf
import io.github.gnadgnaoh.xes2ray.core.schema.summaryOf
import io.github.gnadgnaoh.xes2ray.proxy.ProxyState
import io.github.gnadgnaoh.xes2ray.proxy.Root
import io.github.gnadgnaoh.xes2ray.proxy.kernelLacks
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.runningFold

@Composable
fun Home(model: Model, library: Library, go: (Place) -> Unit, showServers: () -> Unit) {
    val state by model.proxy.state.collectAsStateWithLifecycle()
    val withVpn = rememberVpnPermission(model)
    // Without it nobody hears when the proxy has failed. Android asks only until it got an answer.
    val notifications = rememberLauncherForActivityResult(RequestPermission()) {}
    fun switch(on: Boolean) {
        val server = library.server ?: return showServers()
        if (!on) return model.proxy.switch(false)
        val start = {
            model.proxy.switch(true)
            if (server.id !in library.checks) model.checks.start(listOf(server.id))
            if (Build.VERSION.SDK_INT >= 33) notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (library.settings.mode.needsRoot) start() else withVpn(start)
    }
    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                { Text("XES2Ray") },
                actions = { IconButton({ go(Place.Log) }) { Icon(R.drawable.ic_log, t("Log", "Nhật ký")) } },
                colors = barColors,
            )
        },
        containerColor = pageColor,
    ) { padding ->
        Contents(padding) {
            Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), Arrangement.spacedBy(20.dp), Alignment.CenterHorizontally) {
                val on = state.shows(library.on)
                PowerButton(state, on) { switch(!on) }
                Headline(state, on, library.settings.mode)
            }
            Problems(model, library, state, go) { withVpn { model.proxy.use(Mode.Vpn, on = true) } }
            val rates = remember(state.isOn) { if (state.isOn) rates(model.proxy.traffic) else flowOf(null) }.collectAsStateWithLifecycle(null)
            val used by remember(rates) { derivedStateOf { rates.value?.total?.server } }
            ServerCard(model, library, used, showServers)
            TrafficCard(rates)
        }
    }
}

@Composable
private fun PowerButton(state: ProxyState, on: Boolean, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val (background, foreground) = when {
        !on -> colors.surfaceContainerHighest to colors.onSurfaceVariant
        state.status?.state == Status.State.Down -> colors.errorContainer to colors.onErrorContainer
        state.status?.state == Status.State.Paused -> colors.secondaryContainer to colors.onSecondaryContainer
        else -> colors.primary to colors.onPrimary
    }
    val container by animateColorAsState(background)
    val content by animateColorAsState(foreground)
    val corner by animateIntAsState(if (on) 34 else 50)
    val touch = LocalHapticFeedback.current
    val now = if (on) t("On", "Đang bật") else t("Off", "Đã tắt")
    Box(contentAlignment = Alignment.Center) {
        Surface(
            {
                touch.performHapticFeedback(if (on) HapticFeedbackType.ToggleOff else HapticFeedbackType.ToggleOn)
                onClick()
            },
            Modifier.size(152.dp).semantics {
                role = Role.Switch
                contentDescription = "Proxy"
                stateDescription = now
            },
            shape = RoundedCornerShape(corner), color = container, contentColor = content,
        ) { Box(contentAlignment = Alignment.Center) { Icon(R.drawable.ic_power, modifier = Modifier.size(64.dp)) } }
        AnimatedVisibility(state.wanted != null, enter = fadeIn(), exit = fadeOut()) { CircularWavyProgressIndicator(Modifier.size(192.dp)) }
    }
}

@Composable
private fun Headline(state: ProxyState, on: Boolean, mode: Mode) = Column(horizontalAlignment = Alignment.CenterHorizontally) {
    val status = state.status
    val title = when {
        state.wanted != null && state.root == Root.Asking -> t("Waiting for root access…", "Đang chờ quyền root…")
        state.wanted == true -> t("Switching on…", "Đang bật…")
        state.wanted == false -> t("Switching off…", "Đang tắt…")
        !on -> t("Off", "Đã tắt")
        status?.state == Status.State.Paused -> t("Paused on this network", "Tạm nghỉ ở mạng này")
        status?.state == Status.State.Down -> t("Not working", "Đang gặp sự cố")
        else -> t("On", "Đang hoạt động")
    }
    Text(title, style = MaterialTheme.typography.headlineSmallEmphasized)
    if (on && status != null) {
        val network = when (status.kind) {
            Status.Kind.Wifi -> listOfNotNull("Wi-Fi", status.wifi).joinToString(" ")
            Status.Kind.Mobile -> t("Mobile data", "Mạng di động")
            Status.Kind.Wired -> t("Cable", "Mạng dây")
            Status.Kind.Vpn -> "VPN"
            null -> t("No network", "Không có mạng")
        }
        val now by ticks.collectAsStateWithLifecycle(SystemClock.elapsedRealtime())
        val time = status.since?.let { DateUtils.formatElapsedTime((now - it).coerceAtLeast(0) / 1000) }
        Text(
            listOfNotNull(nameOf(mode), network, time).joinToString(" · "),
            color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyLarge,
        )
        status.core?.let { Text(nameOf(it), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium) }
    }
}

fun nameOf(core: Core): String = if (core == Core.Xray) "Xray" else "XES2Ray Core"

fun nameOf(mode: Mode): String = when (mode) {
    Mode.Tproxy -> "TPROXY"
    Mode.Redirect -> "REDIRECT + TPROXY"
    Mode.Tun -> "TUN"
    Mode.Tun2socks -> "TUN2SOCKS"
    Mode.Bpf2socks -> "BPF2SOCKS"
    Mode.Vpn -> "VPN"
}

private val ticks = flow {
    while (true) {
        emit(SystemClock.elapsedRealtime())
        delay(1000)
    }
}

/** Some kernels only do so until the next start. */
private fun isIgnored(problem: String) = "ignores bpf2socks" in problem

/** What to do about a [problem] with this [mode] in the words of xes2rayd, if that is known. */
@Composable
private fun adviceOn(problem: String, mode: Mode): String? = when {
    isIgnored(problem) -> t(
        "The kernel of this phone ignores BPF2SOCKS. Start the phone again or use another mode.",
        "Nhân của máy này đang bỏ qua BPF2SOCKS. Hãy khởi động lại máy hoặc dùng chế độ khác.",
    )
    kernelLacks(problem) -> t(
        "The kernel of this phone cannot do ${nameOf(mode)}. Use another mode.",
        "Nhân của máy này không chạy được ${nameOf(mode)}. Hãy dùng chế độ khác.",
    )
    else -> null
}

@Composable
private fun Problems(model: Model, library: Library, state: ProxyState, go: (Place) -> Unit, useVpn: () -> Unit) {
    val problem = state.problem
    val status = state.status
    val mode = library.settings.mode
    val showLog = t("Open the log", "Mở nhật ký") to { go(Place.Log) }

    // Nobody has to wait until a mistake in our core has been found. But the user decides about that.
    val xrayForNow = t("Use Xray for now", "Dùng tạm Xray") to { model.proxy.use(Core.Xray) }
    fun isOfOurs(problem: String) = library.settings.core == Core.Xes2ray && nameOf(Core.Xes2ray) in problem
    val sorry = t(
        "The core has a problem. Please send a report from the log, so that it can be corrected.",
        "Lõi gặp lỗi. Hãy vào nhật ký gửi báo cáo lỗi để sửa.",
    )
    when {
        state.wanted != null -> {}
        state.root == Root.Missing || state.root == Root.Denied -> ProblemCard(
            t("The app is not allowed to use root", "App chưa được cấp quyền root"),
            if (state.root == Root.Denied) {
                t("Allow XES2Ray in your root manager, then switch it on again.", "Hãy cho phép XES2Ray trong app quản lý root, rồi bật lại.")
            } else {
                t(
                    "In KernelSU or APatch, open the manager and allow XES2Ray first. With Magisk it asks by itself.",
                    "Với KernelSU hoặc APatch, hãy mở app quản lý và cấp quyền cho XES2Ray trước. Magisk thì sẽ tự hỏi.",
                )
            },
            problem,
            t("Go without root", "Dùng không cần root") to useVpn,
            model.proxy::forget,
        )
        problem != null -> {
            // Mostly it is the server that makes no sense, which a core says in its own words.
            val server = library.server
            val mistake = remember(server) { server?.let { problemsOf(it.outbound, library.settings.core).find { found -> !found.isWarning } } }
            ProblemCard(
                if (state.isOn) t("The change was not applied", "Thay đổi chưa được áp dụng") else t("It could not be switched on", "Không bật được"),
                listOfNotNull(
                    mistake?.what?.here?.let { "$it." },
                    adviceOn(problem, mode) ?: sorry.takeIf { mistake == null && isOfOurs(problem) },
                    if (state.isOn) t("The proxy goes on as before.", "Proxy vẫn chạy như trước.") else null,
                ).joinToString(" ").ifEmpty { null },
                problem,
                if (mistake == null) showLog else t("Edit the server", "Sửa máy chủ") to { go(Place.Editor(server!!.id)) },
                model.proxy::forget,
                other = xrayForNow.takeIf { isOfOurs(problem) },
            )
        }
        status?.problem != null -> {
            val why = status.problem!!
            val simpler = mode.simpler?.takeIf { kernelLacks(why) }
            ProblemCard(
                t("The proxy has stopped", "Proxy đã dừng"),
                listOfNotNull(
                    t("It is tried again from time to time.", "App vẫn đang thử lại theo từng đợt."),
                    adviceOn(why, mode) ?: sorry.takeIf { isOfOurs(why) },
                ).joinToString(" "),
                why,
                if (simpler == null) showLog else t("Use ${nameOf(simpler)}", "Dùng ${nameOf(simpler)}") to { model.proxy.use(simpler, on = true) },
                other = xrayForNow.takeIf { isOfOurs(why) },
            )
        }
    }
    state.replaced?.let { (wanted, why) ->
        ProblemCard(
            t("${nameOf(mode)} is in use", "Đang dùng ${nameOf(mode)}"),
            if (isIgnored(why)) {
                t(
                    "The kernel of this phone ignores BPF2SOCKS at the moment. You can choose it again after a restart of the phone.",
                    "Nhân của máy này đang bỏ qua BPF2SOCKS. Khởi động lại máy rồi chọn lại BPF2SOCKS là dùng được.",
                )
            } else {
                t(
                    "The kernel of this phone cannot do ${nameOf(wanted)}, so the app has taken another mode.",
                    "Nhân của máy này không chạy được ${nameOf(wanted)} nên app đã đổi chế độ.",
                )
            },
            why, close = model.proxy::forget, serious = false,
        )
    }
    if (state.wanted == null && status?.state == Status.State.On && status.silentProvider != null) SilentProvider(status.silentProvider!!)
    var read by rememberSaveable { mutableStateOf<String?>(null) }
    if (state.isOn && status?.mistake != null && status.mistake != read) {
        ProblemCard(
            t("${nameOf(Core.Xes2ray)} has made a mistake", "${nameOf(Core.Xes2ray)} vừa gặp lỗi"),
            t(
                "It has recovered by itself, but some connections were lost. Please send a report from the log, so that it can be corrected.",
                "Lõi đã tự chạy tiếp, nhưng vài kết nối bị ngắt. Hãy vào nhật ký gửi báo cáo lỗi để sửa.",
            ),
            status.mistake, showLog, { read = status.mistake }, serious = false, other = xrayForNow,
        )
    }
    if (state.isOn && status?.withoutIpv6 != null) {
        ProblemCard(
            t("IPv6 is off", "IPv6 đang tắt"),
            t("This phone cannot lead IPv6 through the proxy, so apps only get IPv4.", "Máy này không dẫn được IPv6 qua proxy, nên app chỉ dùng IPv4."),
            status.withoutIpv6, serious = false,
        )
    }
}

@Composable
private fun SilentProvider(provider: String) {
    val context = LocalContext.current
    ProblemCard(
        t("Private DNS does not answer", "DNS riêng tư không trả lời"),
        t(
            "Android asks only $provider for the names of websites, but this server does not get through to it. " +
                "Pick another server, or turn private DNS off in the settings of Android.",
            "Android chỉ hỏi địa chỉ trang web ở $provider, mà máy chủ này không kết nối được tới đó. " +
                "Hãy chọn máy chủ khác, hoặc tắt DNS riêng tư trong cài đặt của Android.",
        ),
        button = t("Open the settings", "Mở cài đặt") to { context.open(Settings.ACTION_WIRELESS_SETTINGS) },
    )
}

/** [details] are in the words of the programs. */
@Composable
fun ProblemCard(
    title: String,
    text: String?,
    details: String? = null,
    button: Pair<String, () -> Unit>? = null,
    close: (() -> Unit)? = null,
    serious: Boolean = true,
    other: Pair<String, () -> Unit>? = null,
) {
    val colors = MaterialTheme.colorScheme
    Card(
        shape = MaterialTheme.shapes.largeIncreased,
        colors = if (serious) CardDefaults.cardColors(colors.errorContainer, colors.onErrorContainer) else CardDefaults.cardColors(cardColor),
    ) {
        Row(Modifier.padding(16.dp), Arrangement.spacedBy(16.dp)) {
            Icon(if (serious) R.drawable.ic_error else R.drawable.ic_info)
            Column(Modifier.weight(1f), Arrangement.spacedBy(4.dp)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                if (text != null) Text(text, style = MaterialTheme.typography.bodyMedium)
                if (!details.isNullOrBlank()) Details(details)
                if (button != null) {
                    FlowRow(Modifier.padding(top = 8.dp), Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(button.second) { Text(button.first) }
                        if (other != null) TextButton(other.second) { Text(other.first) }
                    }
                }
            }
            if (close != null) IconButton(close, Modifier.size(24.dp)) { Icon(R.drawable.ic_close, t("Close", "Đóng")) }
        }
    }
}

/** [used] is the id of the server that does the work, if that is known. */
@Composable
private fun ServerCard(model: Model, library: Library, used: String?, showServers: () -> Unit) {
    val server = library.server
    val running by model.checks.running.collectAsStateWithLifecycle()
    if (server == null) {
        Card(shape = MaterialTheme.shapes.largeIncreased, colors = CardDefaults.cardColors(cardColor)) {
            Column(Modifier.fillMaxWidth().padding(24.dp), Arrangement.spacedBy(8.dp), Alignment.CenterHorizontally) {
                Text(t("There is no server yet", "Chưa có máy chủ nào"), style = MaterialTheme.typography.titleMedium)
                Text(
                    t("Add a vless:// link, a QR code or a subscription.", "Hãy thêm link vless://, mã QR hoặc gói đăng ký."),
                    textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyMedium,
                )
                Button(showServers, Modifier.padding(top = 8.dp)) { Text(t("Add a server", "Thêm máy chủ")) }
            }
        }
        return
    }
    val check = library.checks[server.id]
    Group {
        ListItem(
            showServers,
            leadingContent = { Icon(R.drawable.ic_servers) },
            supportingContent = { Text(listOfNotNull(summaryOf(server.outbound), check?.country?.let { country(it) }).joinToString("\n")) },
            trailingContent = { CheckButton(check, server.id in running) { model.checks.start(listOf(server.id)) } },
            colors = entryColors,
        ) { Text(server.name, maxLines = 1, overflow = TextOverflow.Ellipsis) }
        if (check?.problem != null) {
            ListItem(
                leadingContent = { Icon(R.drawable.ic_warning) },
                supportingContent = check.details?.let { { Details(it) } },
                colors = entryColors,
            ) { Text(check.problem!!.here) }
            if (library.servers.size > 1) Entry(t("Use the fastest server", "Dùng máy chủ nhanh nhất"), t("Tests all of them first", "Thử tất cả rồi chọn"), R.drawable.ic_bolt) { model.useFastest() }
        }
        library.standIns.find { it.id == used }?.let { other ->
            Entry(
                t("${other.name} stands in", "Đang dùng tạm ${other.name}"),
                t(
                    "The chosen server does not answer, and is used again once it does. Tap to stay with this one.",
                    "Máy chủ đã chọn không trả lời, khi nào chạy lại app sẽ tự quay về. Chạm để dùng hẳn máy này.",
                ),
                R.drawable.ic_refresh,
            ) { model.store.change { it.copy(selected = other.id) } }
        }
    }
}

/** Shows the result of the last [check]. A tap makes a new one. */
@Composable
fun CheckButton(check: Check?, running: Boolean, onClick: () -> Unit) = FilledTonalButton(onClick, enabled = !running) {
    when {
        running -> CircularWavyProgressIndicator(Modifier.size(24.dp))
        check?.delay != null -> Text("${check.delay} ms")
        check?.problem != null -> Text(t("Failed", "Lỗi"), color = MaterialTheme.colorScheme.error)
        else -> Text(t("Test", "Thử"))
    }
}

/** Bytes, and bytes per second. */
private class Rates(val total: Traffic, val up: Long = 0, val down: Long = 0, val at: Long = SystemClock.elapsedRealtime())

private fun rates(traffic: Flow<Traffic>): Flow<Rates?> = traffic.runningFold(null as Rates?) { last, now ->
    if (last == null) return@runningFold Rates(now)
    val time = (SystemClock.elapsedRealtime() - last.at).coerceAtLeast(1)
    // After a crash it starts again from 0.
    fun rate(before: Long, after: Long) = (after - before).coerceAtLeast(0) * 1000 / time
    Rates(now, rate(last.total.up, now.up), rate(last.total.down, now.down))
}

@Composable
private fun TrafficCard(rates: State<Rates?>) {
    val now = rates.value ?: return
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Amount(R.drawable.ic_down, t("Download", "Tải xuống"), now.down, now.total.down, Modifier.weight(1f))
        Amount(R.drawable.ic_up, t("Upload", "Tải lên"), now.up, now.total.up, Modifier.weight(1f))
    }
}

@Composable
private fun Amount(@DrawableRes icon: Int, name: String, rate: Long, total: Long, modifier: Modifier) =
    Surface(modifier, MaterialTheme.shapes.largeIncreased, cardColor) {
        Column(Modifier.fillMaxWidth().padding(16.dp), Arrangement.spacedBy(2.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(icon, modifier = Modifier.size(20.dp))
                Text(name, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.labelLarge)
            }
            Text("${bytes(rate)}/s", style = MaterialTheme.typography.titleLargeEmphasized)
            Text(bytes(total), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        }
    }
