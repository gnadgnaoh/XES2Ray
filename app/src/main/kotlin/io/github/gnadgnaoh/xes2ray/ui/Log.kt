package io.github.gnadgnaoh.xes2ray.ui

import android.content.ClipData
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.CreateDocument
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.FilterChip
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.gnadgnaoh.xes2ray.App
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.LogLevel
import io.github.gnadgnaoh.xes2ray.data.LogLine
import io.github.gnadgnaoh.xes2ray.data.News
import io.github.gnadgnaoh.xes2ray.data.readLog
import io.github.gnadgnaoh.xes2ray.system.writeReport
import java.io.File
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** So much can still be shown. In a [report][Report] there is more. */
private const val LINES = 2000

@Composable
fun Log(model: Model, library: Library, back: () -> Unit) {
    val state by model.proxy.state.collectAsStateWithLifecycle()
    val lines = remember { mutableStateListOf<LogLine>() }
    var ofCore by rememberSaveable { mutableStateOf(true) }
    var problems by rememberSaveable { mutableStateOf(false) }
    val shown by remember { derivedStateOf { lines.filter { it.isProblem || !problems } } }
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboard.current
    LaunchedEffect(ofCore) {
        lines.clear()
        model.proxy.log(ofCore).collect { text ->
            val atEnd = !list.canScrollForward
            lines += readLog(text)
            if (lines.size > LINES) lines.removeRange(0, lines.size - LINES)
            // Whoever reads older lines does not want to lose them.
            if (atEnd && shown.isNotEmpty()) list.scrollToItem(shown.lastIndex)
        }
    }
    Page(
        t("Log", "Nhật ký"), back,
        actions = {
            if (shown.isNotEmpty()) {
                val copy = t("Copy", "Sao chép")
                IconButton({
                    val text = shown.joinToString("\n") { "${it.time} ${it.level} ${it.text}".trim() }
                    scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("XES2Ray", text))) }
                }) { Icon(R.drawable.ic_copy, copy) }
            }
        },
    ) { padding ->
        Column(Modifier.padding(top = padding.calculateTopPadding())) {
            // Each has a log of its own, or nobody would find anything in between all the connections.
            val names = listOf(nameOf(state.status?.core ?: library.settings.core), t("Control", "Điều khiển"))
            PrimaryTabRow(if (ofCore) 0 else 1, containerColor = Color.Transparent) {
                names.forEachIndexed { i, name -> Tab(ofCore == (i == 0), { ofCore = i == 0 }, text = { Text(name) }) }
            }
            FlowRow(Modifier.padding(16.dp, 8.dp, 16.dp), Arrangement.spacedBy(8.dp)) {
                Level(library.settings.logLevel) { model.set { copy(logLevel = it) } }
                FilterChip(problems, { problems = !problems }, { Text(t("Only problems", "Chỉ lỗi và cảnh báo")) })
                Report(model)
            }
            if (shown.isEmpty()) {
                Box(Modifier.fillMaxSize().padding(32.dp), Alignment.Center) {
                    Text(
                        if (problems && lines.isNotEmpty()) {
                            t("There are no problems.", "Không có lỗi hay cảnh báo nào.")
                        } else {
                            t(
                                "Nothing yet. There is a log while the proxy is on. A report also has what was there before.",
                                "Chưa có gì. Nhật ký chỉ hiện khi proxy đang bật. Báo cáo lỗi thì có cả phần trước đó.",
                            )
                        },
                        color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center,
                    )
                }
            } else {
                SelectionContainer {
                    LazyColumn(Modifier.fillMaxSize(), list, PaddingValues(16.dp, 8.dp, 16.dp, padding.calculateBottomPadding() + 16.dp)) {
                        items(shown) { Line(it) }
                    }
                }
            }
        }
    }
}

/** Shows how much is written down, and lets the user change it. */
@Composable
private fun Level(level: LogLevel, onPick: (LogLevel) -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    val choices = listOf(
        Choice(LogLevel.None, t("Nothing", "Không ghi gì")),
        Choice(LogLevel.Error, t("Errors", "Lỗi")),
        Choice(LogLevel.Warning, t("Warnings", "Cảnh báo"), t("The usual", "Thường dùng")),
        Choice(LogLevel.Info, t("What happens", "Diễn biến"), t("Costs some battery", "Tốn pin hơn một chút")),
        Choice(
            LogLevel.Debug, t("Everything", "Tất cả"),
            t(
                "Also each connection and each name, and all of it is kept in files. The best for finding a mistake.",
                "Cả từng kết nối và từng tên miền, và lưu thành tệp trên máy. Tốt nhất khi cần tìm lỗi.",
            ),
        ),
    )
    val name = choices.first { it.value == level }.name
    AssistChip({ open = true }, { Text(t("Detail: $name", "Mức ghi: $name")) }, leadingIcon = { Icon(R.drawable.ic_tune) })
    if (open) {
        ChoiceDialog(
            t("Level of detail", "Mức chi tiết"), choices, level,
            t("Changing it interrupts connections for a moment.", "Khi đổi, các kết nối sẽ bị ngắt trong giây lát."),
            { open = false },
        ) {
            open = false
            onPick(it)
        }
    }
}

/** Makes a file for whoever has to find a mistake. */
@Composable
private fun Report(model: Model) {
    var asking by rememberSaveable { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    fun make(use: (File) -> Unit) {
        busy = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    use((context.applicationContext as App).writeReport(model.store.loaded(), model.proxy.state.value))
                }
            } catch (e: IOException) {
                model.tell(News(Text("There is no report", "Không tạo được báo cáo"), listOf(Text(e.toString(), e.toString()))))
            }
            busy = false
        }
    }
    val save = rememberLauncherForActivityResult(CreateDocument("text/plain")) { place ->
        if (place != null) {
            make { report ->
                context.contentResolver.openOutputStream(place)?.use { output -> report.inputStream().use { it.copyTo(output) } }
                model.tell(News(Text("The report is saved", "Đã lưu báo cáo")))
            }
        }
    }
    AssistChip(
        { asking = true }, { Text(if (busy) t("One moment…", "Đang gom…") else t("Report a problem", "Báo cáo lỗi")) },
        enabled = !busy, leadingIcon = { Icon(R.drawable.ic_share) },
    )
    if (asking) {
        AlertDialog(
            { asking = false },
            confirmButton = {
                TextButton({ asking = false; save.launch("XES2Ray.txt") }) { Text(t("Save", "Lưu vào máy")) }
                TextButton({ asking = false; make { send(context, it) } }) { Text(t("Share", "Chia sẻ")) }
            },
            dismissButton = { TextButton({ asking = false }) { Text(t("Cancel", "Hủy")) } },
            title = { Text(t("Report a problem", "Báo cáo lỗi")) },
            text = {
                Text(
                    t(
                        "Puts the log and the state of this phone's network into one file, for whoever helps you. It contains the address of your server, names of websites you have visited and names of your apps, but nothing that lets others use the server.",
                        "Gom nhật ký và tình trạng mạng của máy vào một tệp, để bạn gửi cho người giúp mình. Trong đó có địa chỉ máy chủ, tên các trang web đã mở và tên ứng dụng trên máy, nhưng không có gì để người khác dùng được máy chủ của bạn.",
                    ),
                )
            },
        )
    }
}

@Composable
private fun Line(line: LogLine) {
    val colors = MaterialTheme.colorScheme
    val color = when (line.level) {
        "Error" -> colors.error
        "Warning" -> colors.tertiary
        else -> colors.onSurface
    }
    Text(
        buildAnnotatedString {
            if (line.time.isNotEmpty()) withStyle(SpanStyle(colors.onSurfaceVariant)) { append(line.time + " ") }
            withStyle(SpanStyle(color)) { append(line.text) }
        },
        Modifier.padding(vertical = 1.dp), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
    )
}
