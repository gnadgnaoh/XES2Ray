package io.github.gnadgnaoh.xes2ray.ui

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.model.Dns
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Route
import io.github.gnadgnaoh.xes2ray.core.model.Rule
import io.github.gnadgnaoh.xes2ray.core.schema.Field
import io.github.gnadgnaoh.xes2ray.core.schema.Here
import io.github.gnadgnaoh.xes2ray.core.schema.dnsFields
import io.github.gnadgnaoh.xes2ray.core.schema.ruleFields
import io.github.gnadgnaoh.xes2ray.data.News
import io.github.gnadgnaoh.xes2ray.system.network
import io.github.gnadgnaoh.xes2ray.system.provider
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject

/** What does not take the usual way. */
@Composable
fun Rules(model: Model, library: Library, go: (Place) -> Unit, back: () -> Unit) {
    val rules = library.settings.rules
    fun set(change: MutableList<Rule>.() -> Unit) = model.set { copy(rules = this.rules.toMutableList().apply(change)) }
    Page(
        t("Rules", "Quy tắc"), back,
        actions = { IconButton({ go(Place.EditRule(null)) }) { Icon(R.drawable.ic_add, t("Add a rule", "Thêm quy tắc")) } },
    ) { padding ->
        Contents(padding) {
            Note(
                t(
                    "The first rule that fits decides. Everything else uses the proxy, and devices in your own network are always reached directly.",
                    "Quy tắc khớp đầu tiên sẽ quyết định. Phần còn lại đi qua proxy, riêng thiết bị trong mạng nội bộ luôn đi thẳng.",
                ),
            )
            if (rules.isNotEmpty()) {
                Group {
                    rules.forEachIndexed { i, rule ->
                        ListItem(
                            { go(Place.EditRule(i)) },
                            leadingContent = { Icon(iconOf(rule.to), nameOf(rule.to)) },
                            supportingContent = { Text(nameOf(rule.to)) },
                            trailingContent = {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Switch(rule.enabled, { on -> set { this[i] = rule.copy(enabled = on) } })
                                    Menu(t("Options for ${titleOf(rule)}", "Tùy chọn của ${titleOf(rule)}")) {
                                        if (i > 0) Item(R.drawable.ic_up, t("Move up", "Đưa lên")) { set { add(i - 1, removeAt(i)) } }
                                        if (i < rules.lastIndex) Item(R.drawable.ic_down, t("Move down", "Đưa xuống")) { set { add(i + 1, removeAt(i)) } }
                                        Item(R.drawable.ic_delete, t("Delete", "Xóa")) { set { removeAt(i) } }
                                    }
                                }
                            },
                            colors = entryColors,
                        ) { Text(titleOf(rule), maxLines = 2, overflow = TextOverflow.Ellipsis) }
                    }
                }
            } else if (isVietnamese) {
                FilledTonalButton({ set { add(Rule(Route.Direct, "Trang Việt Nam (.vn)", domains = listOf("vn"))) } }) { Text("Cho tên miền .vn đi thẳng") }
            }
        }
    }
}

private fun iconOf(route: Route) = when (route) {
    Route.Proxy -> R.drawable.ic_vpn
    Route.Direct -> R.drawable.ic_direct
    Route.Block -> R.drawable.ic_block
}

@Composable
private fun nameOf(route: Route) = when (route) {
    Route.Proxy -> t("Uses the proxy", "Đi qua proxy")
    Route.Direct -> t("Goes directly", "Đi thẳng")
    Route.Block -> t("Blocked", "Bị chặn")
}

@Composable
private fun titleOf(rule: Rule): String = rule.name.ifEmpty {
    val ports = rule.ports.takeIf { it.isNotEmpty() }?.let { t("port $it", "cổng $it") }
    (rule.domains + rule.ips + listOfNotNull(ports, rule.network.uppercase().takeIf { it.isNotEmpty() })).joinToString()
}

/** Changes the rule at [index], or adds one. */
@Composable
fun EditRule(model: Model, library: Library, index: Int?, back: () -> Unit) {
    val draft = rememberDraft { AppJson.encodeToJsonElement(index?.let(library.settings.rules::getOrNull) ?: Rule(Route.Direct)).jsonObject }
    Form(model, if (index == null) t("New rule", "Quy tắc mới") else t("Edit rule", "Sửa quy tắc"), draft, ruleFields, back) { json ->
        val rule = AppJson.decodeFromJsonElement<Rule>(json)
        if (rule.copy(to = Route.Proxy, name = "", enabled = true) == Rule(Route.Proxy)) {
            model.tell(News(Text("Fill in at least one condition", "Hãy điền ít nhất một điều kiện")))
            false
        } else {
            model.set { copy(rules = if (index == null) rules + rule else rules.mapIndexed { i, old -> if (i == index) rule else old }) }
            true
        }
    }
}

@Composable
fun EditDns(model: Model, library: Library, back: () -> Unit) {
    val draft = rememberDraft { AppJson.encodeToJsonElement(library.settings.dns).jsonObject }
    val context = LocalContext.current
    val provider = remember { context.network?.let(context::provider) }
    val note = provider?.let {
        t(
            "Private DNS is on in Android. Apps therefore ask $it for names, also through the proxy. These settings are for the few that do not.",
            "Android đang bật DNS riêng tư, nên các app hỏi tên miền ở $it, vẫn qua proxy. Phần dưới đây chỉ dùng cho số ít app không theo cách đó.",
        )
    }
    Form(model, "DNS", draft, dnsFields, back, note) {
        model.set { copy(dns = AppJson.decodeFromJsonElement<Dns>(it)) }
        true
    }
}

/** A page with all [fields] of an object. [save] returns whether that was possible. */
@Composable
private fun Form(
    model: Model,
    title: String,
    draft: Draft<JsonObject>,
    fields: List<Field>,
    back: () -> Unit,
    note: String? = null,
    save: (JsonObject) -> Boolean,
) = EditPage(
    title, draft.isChanged, back,
    save = {
        if (draft.bad.isNotEmpty()) model.tell(News(Text("Some boxes are not filled in correctly", "Còn ô chưa điền đúng"))) else if (save(draft.now)) back()
    },
) {
    if (note != null) Note(note)
    FieldViews(draft, fields, Here(draft.now, draft.now), "") { field, value -> draft.now = draft.now.with(field, value) }
}
