package io.github.gnadgnaoh.xes2ray.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.PrettyJson
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.link.tidy
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.newId
import io.github.gnadgnaoh.xes2ray.core.schema.Problem
import io.github.gnadgnaoh.xes2ray.core.schema.Section
import io.github.gnadgnaoh.xes2ray.core.schema.problemsOf
import io.github.gnadgnaoh.xes2ray.core.schema.sectionsOf
import io.github.gnadgnaoh.xes2ray.core.text
import io.github.gnadgnaoh.xes2ray.data.News
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonObject

/** Changes the server with this [id], or makes a new one. */
@Composable
fun Editor(model: Model, library: Library, id: String?, back: () -> Unit) {
    val draft = rememberDraft { library.servers.find { it.id == id } ?: Server(newId(), "", json("protocol" to "vless", "settings" to json("port" to 443))) }
    // The whole server as JSON, while it is edited in that form.
    var source by rememberSaveable { mutableStateOf<String?>(null) }
    var objections by remember { mutableStateOf<List<String>?>(null) }
    var isWarning by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    // A form that nobody has filled in yet is no reason for warnings.
    var tried by rememberSaveable { mutableStateOf(id != null) }
    val scope = rememberCoroutineScope()
    val vietnamese = isVietnamese

    /** Takes the JSON over into the form. False if there is something wrong with it. */
    fun takeSource(): Boolean {
        val text = source ?: return true
        val outbound = outboundIn(text)
        if (outbound == null) {
            model.tell(News(Text("This is not the JSON of a VLESS server", "Đây không phải JSON của một máy chủ VLESS")))
            return false
        }
        val tidied = tidy(outbound)
        draft.forget("")
        draft.now = draft.now.copy(outbound = tidied.outbound)
        source = null
        if (tidied.notes.isNotEmpty()) model.tell(News(Text("Some of it was left out", "Có phần đã bị bỏ qua"), tidied.notes))
        return true
    }

    fun save() {
        val server = draft.now.run { copy(name = name.trim().ifEmpty { outbound.text("settings.address").orEmpty() }) }
        model.store.change { it.plus(server) }
        model.checks.start(listOf(server.id))
        back()
    }

    fun trySave() {
        tried = true
        if (!takeSource()) return
        if (draft.bad.isNotEmpty()) return model.tell(News(Text("Some boxes are not filled in correctly", "Còn ô chưa điền đúng")))
        val server = draft.now
        val (warnings, problems) = problemsOf(server.outbound, library.settings.core).partition { it.isWarning }
        isWarning = problems.isEmpty()
        if (problems.isNotEmpty()) {
            objections = problems.map { it.what.get(vietnamese) }
            return
        }
        saving = true
        scope.launch {
            val complaint = withContext(Dispatchers.IO) { complaintOf(model, library, server) }
            saving = false
            isWarning = complaint == null
            val all = listOfNotNull(complaint) + warnings.map { it.what.get(vietnamese) }
            if (all.isEmpty()) save() else objections = all
        }
    }

    EditPage(
        if (id == null) t("New server", "Máy chủ mới") else t("Edit server", "Sửa máy chủ"),
        draft.isChanged || source?.let { outboundIn(it) != draft.now.outbound } == true, back, ::trySave, saving,
        actions = {
            IconButton({ if (source == null) source = PrettyJson.encodeToString(draft.now.outbound) else takeSource() }) {
                if (source == null) Icon(R.drawable.ic_code, t("Edit as JSON", "Sửa dạng JSON")) else Icon(R.drawable.ic_tune, t("Edit as a form", "Sửa dạng biểu mẫu"))
            }
        },
    ) {
        val text = source
        if (text != null) {
            OutlinedTextField(
                text, { source = it }, Modifier.fillMaxWidth(),
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace), isError = remember(text) { outboundIn(text) == null },
                keyboardOptions = KeyboardOptions(KeyboardCapitalization.None, autoCorrectEnabled = false),
            )
            return@EditPage
        }
        About(draft, library)
        val outbound = draft.now.outbound
        val problems = remember(outbound) { problemsOf(outbound, library.settings.core) }
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            for (section in sectionsOf(outbound)) {
                if (section.shown(outbound)) SectionView(draft, section, problems.filter { tried && it.section == section.id })
            }
        }
    }
    objections?.let { list ->
        AlertDialog(
            { objections = null },
            confirmButton = { TextButton({ objections = null }) { Text(t("Go on editing", "Sửa tiếp")) } },
            dismissButton = { TextButton({ objections = null; save() }) { Text(t("Save anyway", "Vẫn lưu")) } },
            title = { Text(if (isWarning) t("This is not safe", "Cấu hình này không an toàn") else t("This will not work", "Cấu hình này chưa chạy được")) },
            text = { Text(list.joinToString("\n\n")) },
        )
    }
}

private fun outboundIn(text: String): JsonObject? = try {
    (AppJson.parseToJsonElement(text) as? JsonObject)?.takeIf { it.text("protocol")?.lowercase() == "vless" }
} catch (_: SerializationException) {
    null
}

/** What the core itself has against the server. */
private fun complaintOf(model: Model, library: Library, server: Server): String? = try {
    model.cores.complaint(library, server)
} catch (_: IOException) {
    // Without a core nothing works, and that is said elsewhere.
    null
}

/** What only this app knows about the server. */
@Composable
private fun About(draft: Draft<Server>, library: Library) = Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
    val server = draft.now
    OutlinedTextField(server.name, { draft.now = server.copy(name = it) }, Modifier.fillMaxWidth(), label = { Text(t("Name", "Tên")) }, singleLine = true)
    // Servers that are reached through this one would lead in a circle.
    fun leadsHere(other: Server): Boolean = generateSequence(other) { each -> library.servers.find { it.id == each.via } }.take(library.servers.size + 1).any { it.id == server.id }
    val others = library.servers.filterNot(::leadsHere)
    if (others.isNotEmpty()) {
        val none = t("None", "Không")
        Dropdown(
            t("Reached through", "Đi qua máy chủ"), others.find { it.id == server.via }?.name ?: none,
            t("First connects to that server, and from there to this one.", "Kết nối tới máy chủ đó trước, rồi từ đó mới tới máy chủ này."),
            listOf(none) + others.map { it.name },
        ) { draft.now = server.copy(via = others.getOrNull(it - 1)?.id) }
    }
    if (library.settings.standIns && library.settings.core == Core.Xes2ray) {
        Toggle(
            t("May stand in for others", "Được thay tạm cho máy khác"),
            t("The app may go on with this server when the chosen one does not work.", "App được chuyển sang máy này khi máy đang chọn bị lỗi."),
            server.standsIn,
        ) { draft.now = server.copy(standsIn = it) }
    }
}

@Composable
private fun SectionView(draft: Draft<Server>, section: Section, problems: List<Problem>) {
    var open by rememberSaveable(section.id) { mutableStateOf(section.fields.any { it.basic || it.required } && section.id != "mux") }
    val turn by animateFloatAsState(if (open) 180f else 0f)
    val outbound = draft.now.outbound
    Surface(shape = MaterialTheme.shapes.largeIncreased, color = cardColor) {
        Column {
            Row(Modifier.fillMaxWidth().clickable { open = !open }.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(section.title.here, style = MaterialTheme.typography.titleMedium)
                    for (problem in problems) Text(problem.what.here, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
                Icon(R.drawable.ic_expand, modifier = Modifier.rotate(turn))
            }
            AnimatedVisibility(open) {
                Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp), Arrangement.spacedBy(8.dp)) {
                    val path = if (section.scope.isEmpty()) "" else "${section.scope}."
                    FieldViews(draft, section.fields, section.here(outbound), path) { field, value ->
                        draft.now = draft.now.run { copy(outbound = section.set(this.outbound, field, value)) }
                    }
                }
            }
        }
    }
}
