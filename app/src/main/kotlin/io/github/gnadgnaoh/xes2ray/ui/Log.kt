package io.github.gnadgnaoh.xes2ray.ui

import android.content.ClipData
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.LogLevel
import io.github.gnadgnaoh.xes2ray.data.LogLine
import io.github.gnadgnaoh.xes2ray.data.readLog
import kotlinx.coroutines.launch

/** So much is enough to find a mistake, and can still be shown and sent. */
private const val LINES = 2000

@Composable
fun Log(model: Model, library: Library, back: () -> Unit) {
    val lines = remember { mutableStateListOf<LogLine>() }
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboard.current
    val context = LocalContext.current
    var sending by rememberSaveable { mutableStateOf(false) }
    var choosing by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        model.proxy.log.collect { text ->
            val atEnd = !list.canScrollForward
            lines += readLog(text)
            if (lines.size > LINES) lines.removeRange(0, lines.size - LINES)
            // Whoever reads older lines does not want to lose them.
            if (atEnd && lines.isNotEmpty()) list.scrollToItem(lines.lastIndex)
        }
    }
    fun text() = lines.joinToString("\n") { "${it.time} ${it.level} ${it.text}".trim() }
    Page(
        t("Log", "Nhật ký"), back,
        actions = {
            Menu(t("Options", "Tùy chọn")) {
                Item(R.drawable.ic_tune, t("Level of detail", "Mức chi tiết")) { choosing = true }
                if (lines.isNotEmpty()) {
                    Item(R.drawable.ic_copy, t("Copy", "Sao chép")) { scope.launch { clipboard.setClipEntry(ClipEntry(ClipData.newPlainText("XES2Ray", text()))) } }
                    Item(R.drawable.ic_share, t("Share", "Chia sẻ")) { sending = true }
                }
            }
        },
    ) { padding ->
        if (lines.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(padding).padding(32.dp), Alignment.Center) {
                Text(
                    t("Nothing yet. There is a log while the proxy is on.", "Chưa có gì. Nhật ký chỉ có khi proxy đang bật."),
                    color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center,
                )
            }
        } else {
            SelectionContainer {
                LazyColumn(
                    Modifier.fillMaxSize(), list,
                    PaddingValues(16.dp, padding.calculateTopPadding() + 8.dp, 16.dp, padding.calculateBottomPadding() + 16.dp),
                ) { items(lines) { Line(it) } }
            }
        }
    }
    if (sending) {
        Question(
            t("Share the log?", "Chia sẻ nhật ký?"),
            t("It can contain the address of your server and names of websites you have visited.", "Nhật ký có thể chứa địa chỉ máy chủ và tên các trang web bạn đã mở."),
            t("Share", "Chia sẻ"), close = { sending = false },
        ) { send(context, text()) }
    }
    if (choosing) {
        ChoiceDialog(
            t("Level of detail", "Mức chi tiết"),
            listOf(
                Choice(LogLevel.None, t("Nothing", "Không ghi gì")),
                Choice(LogLevel.Error, t("Errors", "Lỗi")),
                Choice(LogLevel.Warning, t("Warnings", "Cảnh báo"), t("The usual", "Thường dùng")),
                Choice(LogLevel.Info, t("Everything that happens", "Mọi diễn biến"), t("Costs some battery", "Tốn pin hơn một chút")),
                Choice(LogLevel.Debug, t("Also for developers", "Cả phần cho người phát triển")),
            ),
            library.settings.logLevel,
            t("Changing it interrupts connections for a moment.", "Khi đổi, các kết nối sẽ bị ngắt trong giây lát."),
            { choosing = false },
        ) {
            choosing = false
            model.set { copy(logLevel = it) }
        }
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
