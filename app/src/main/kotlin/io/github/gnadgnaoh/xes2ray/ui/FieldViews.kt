package io.github.gnadgnaoh.xes2ray.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExposedDropdownMenu
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.schema.Field
import io.github.gnadgnaoh.xes2ray.core.schema.Here
import io.github.gnadgnaoh.xes2ray.core.schema.Kind
import io.github.gnadgnaoh.xes2ray.core.schema.Parsed
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Inputs for all [fields] that make sense [here]. [path] leads to the object they are in. The rare ones
 * without a value wait behind a button.
 */
@Composable
fun ColumnScope.FieldViews(draft: Draft<*>, fields: List<Field>, here: Here, path: String, set: (Field, JsonElement?) -> Unit) {
    var all by rememberSaveable(path) { mutableStateOf(false) }
    val shown = fields.filter { it.shown(here) }
    val rare = shown.filter { !it.basic && !it.required && here.scope.at(it.path) == null && path + it.path !in draft.bad }
    // Where everything is rare, nothing has to be hidden from those who look there.
    val hidden = if (all || rare.size == shown.size) emptySet() else rare.toSet()
    for (field in shown) if (field !in hidden) FieldView(draft, field, here, path + field.path) { set(field, it) }
    if (hidden.isNotEmpty()) TextButton({ all = true }) { Text(t("${hidden.size} more options", "${hidden.size} tùy chọn khác")) }
}

@Composable
private fun FieldView(draft: Draft<*>, field: Field, here: Here, path: String, set: (JsonElement?) -> Unit) {
    val value = here.scope.at(field.path)
    when (val kind = field.kind) {
        is Kind.Switch -> Toggle(field, value?.let { kind.show(it) == "true" } ?: kind.byDefault) { on ->
            set(if (on == kind.byDefault) null else JsonPrimitive(on))
        }
        is Kind.Part -> Toggle(field, value != null) { on ->
            draft.forget(path)
            set(if (on) kind.initial else null)
        }
        is Kind.Choice -> ChoiceView(draft, field, kind, value, path, set)
        is Kind.Records -> ListView(draft, field, value, path, EmptyObject, set) { item, itemPath, change ->
            FieldViews(draft, kind.fields, Here(here.outbound, item), itemPath) { inner, new -> change(item.with(inner, new)) }
        }
        is Kind.Layers -> ListView(draft, field, value, path, json("type" to kind.types.first().type), set) { item, itemPath, change ->
            val layer = kind.types.find { it.type == item.text("type") }
            Dropdown(t("Type", "Loại"), layer?.name?.here ?: item.text("type").orEmpty(), layer?.help?.here, kind.types.map { it.name.here }) {
                draft.forget(itemPath)
                change(json("type" to kind.types[it].type))
            }
            val settings = item.obj("settings") ?: EmptyObject
            FieldViews(draft, layer?.fields.orEmpty(), Here(here.outbound, settings), itemPath) { inner, new ->
                val changed = settings.with(inner, new)
                change(JsonObject(if (changed.isEmpty()) item - "settings" else item + ("settings" to changed)))
            }
        }
        else -> TextView(draft, field, kind, value, path, set)
    }
}

@Composable
private fun Toggle(field: Field, checked: Boolean, onChange: (Boolean) -> Unit) = Toggle(field.name.here, field.help?.here, checked, onChange)

@Composable
fun Toggle(name: String, help: String?, checked: Boolean, onChange: (Boolean) -> Unit) = Row(
    Modifier.fillMaxWidth().toggleable(checked, role = Role.Switch, onValueChange = onChange).padding(vertical = 4.dp),
    Arrangement.spacedBy(16.dp), Alignment.CenterVertically,
) {
    Column(Modifier.weight(1f)) {
        Text(name, style = MaterialTheme.typography.bodyLarge)
        help?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall) }
    }
    Switch(checked, null)
}

@Suppress("DEPRECATION") // The newer text boxes keep a text of their own, which would be a second copy of the draft.
@Composable
private fun TextView(draft: Draft<*>, field: Field, kind: Kind, value: JsonElement?, path: String, set: (JsonElement?) -> Unit) {
    val text = draft.text(path, kind, value)
    val problem = if (path in draft.bad) (kind.read(text) as? Parsed.Bad)?.why?.here else null
    val help = problem ?: helpFor(field, value)
    val secret = kind is Kind.Line && kind.secret || kind is Kind.Lines && kind.secret
    var hidden by rememberSaveable(path) { mutableStateOf(true) }
    val oneLine = kind is Kind.Line || kind is Kind.Whole || kind is Kind.Span || kind is Kind.Numbers
    val unit = when (kind) {
        is Kind.Whole -> kind.unit
        is Kind.Span -> kind.unit
        else -> ""
    }
    OutlinedTextField(
        text,
        // Keys can be long, so they may take several lines on the screen.
        { draft.type(path, kind, if (oneLine) it.replace("\n", "") else it, set) },
        Modifier.fillMaxWidth().onFocusChanged { if (!it.isFocused) draft.finish(path) },
        textStyle = if (kind is Kind.Raw || kind is Kind.Authorities) MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace) else MaterialTheme.typography.bodyLarge,
        label = { Text(field.name.here) },
        placeholder = if (kind is Kind.Raw) { { Text(kind.example) } } else null,
        suffix = unit.takeIf(String::isNotEmpty)?.let { { Text(it) } },
        trailingIcon = if (!secret) null else {
            { IconButton({ hidden = !hidden }) { Icon(if (hidden) R.drawable.ic_show else R.drawable.ic_hide, if (hidden) t("Show", "Hiện") else t("Hide", "Ẩn")) } }
        },
        supportingText = help?.let { { Text(it) } },
        isError = problem != null,
        visualTransformation = if (secret && hidden) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = if (kind is Kind.Whole) KeyboardType.Number else KeyboardType.Uri),
        minLines = if (oneLine) 1 else 2,
        maxLines = if (oneLine) 4 else 12,
    )
}

@Composable
private fun ChoiceView(draft: Draft<*>, field: Field, kind: Kind.Choice, value: JsonElement?, path: String, set: (JsonElement?) -> Unit) {
    val names = kind.options.map { it.name.here }
    if (!kind.free) {
        val picked = kind.options.find { it.value == value }?.name?.here ?: value?.let(kind::show).orEmpty()
        Dropdown(field.name.here, picked, field.help?.here, names) { set(kind.options[it].value) }
        return
    }
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(open, { open = it }) {
        OutlinedTextField(
            draft.text(path, kind, value),
            { draft.type(path, kind, it, set) },
            Modifier.fillMaxWidth().menuAnchor(ExposedDropdownMenuAnchorType.PrimaryEditable).onFocusChanged { if (!it.isFocused) draft.finish(path) },
            label = { Text(field.name.here) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(open, Modifier.menuAnchor(ExposedDropdownMenuAnchorType.SecondaryEditable)) },
            supportingText = helpFor(field, value)?.let { { Text(it) } },
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri),
            singleLine = true,
        )
        ExposedDropdownMenu(open, { open = false }) {
            kind.options.forEachIndexed { i, option ->
                DropdownMenuItem({ Text(names[i]) }, {
                    open = false
                    draft.forget(path)
                    set(option.value)
                })
            }
        }
    }
}

/** An empty box should tell what that means. */
@Composable
private fun helpFor(field: Field, value: JsonElement?): String? {
    val hint = field.hint.takeIf { value == null && it.isNotEmpty() }?.replace("\n", ", ")
        ?.let { if (field.required) t("Such as $it", "Ví dụ $it") else t("Default: $it", "Mặc định: $it") }
    return listOfNotNull(field.help?.here, hint).joinToString("\n").ifEmpty { null }
}

@Composable
fun Dropdown(name: String, picked: String, help: String?, choices: List<String>, modifier: Modifier = Modifier, onPick: (Int) -> Unit) {
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(open, { open = it }, modifier) {
        OutlinedTextField(
            picked, {}, Modifier.fillMaxWidth().menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable),
            readOnly = true,
            label = { Text(name) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(open) },
            supportingText = help?.let { { Text(it) } },
            singleLine = true,
        )
        ExposedDropdownMenu(open, { open = false }) {
            choices.forEachIndexed { i, choice ->
                DropdownMenuItem({ Text(choice) }, {
                    open = false
                    onPick(i)
                })
            }
        }
    }
}

/** A list of objects. [item] draws one of them. */
@Composable
private fun ListView(
    draft: Draft<*>,
    field: Field,
    value: JsonElement?,
    path: String,
    new: JsonObject,
    set: (JsonElement?) -> Unit,
    item: @Composable ColumnScope.(item: JsonObject, path: String, change: (JsonObject) -> Unit) -> Unit,
) {
    val items = (value as? JsonArray).orEmpty().map { it as? JsonObject ?: EmptyObject }
    fun change(items: List<JsonObject>) = set(if (items.isEmpty()) null else JsonArray(items))
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(field.name.here, style = MaterialTheme.typography.bodyLarge)
        field.help?.let { Text(it.here, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall) }
        items.forEachIndexed { i, each ->
            OutlinedCard {
                Column(Modifier.padding(12.dp), Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("${i + 1}", Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                        IconButton({
                            // The others move, so what was typed in them would end up in the wrong place.
                            draft.forget("$path[")
                            change(items - each)
                        }) { Icon(R.drawable.ic_delete, t("Delete", "Xóa")) }
                    }
                    item(each, "$path[$i].") { changed -> change(items.mapIndexed { at, other -> if (at == i) changed else other }) }
                }
            }
        }
        TextButton({ change(items + new) }) { Text(t("Add", "Thêm")) }
    }
}
