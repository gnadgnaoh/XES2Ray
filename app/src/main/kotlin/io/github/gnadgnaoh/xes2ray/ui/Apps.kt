package io.github.gnadgnaoh.xes2ray.ui

import android.util.LruCache
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularWavyProgressIndicator
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.model.AppFilter
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.data.InstalledApp
import io.github.gnadgnaoh.xes2ray.data.installedApps
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Which apps use the proxy. */
@Composable
fun Apps(model: Model, library: Library, back: () -> Unit) {
    val packages = LocalContext.current.packageManager
    val settings = library.settings
    val atFirst = remember { settings.apps }
    val apps by produceState<List<InstalledApp>?>(null) {
        // An app that jumped to the top as soon as it is chosen would be confusing.
        value = installedApps(packages).sortedByDescending { app -> app.packages.any { it in atFirst } }
    }
    var wanted by rememberSaveable { mutableStateOf("") }
    var all by rememberSaveable { mutableStateOf(false) }
    val icons = remember { LruCache<String, ImageBitmap>(200) }
    Page(
        t("Apps", "Ứng dụng"), back,
        actions = {
            Menu(t("Options", "Tùy chọn")) {
                Item(R.drawable.ic_show, if (all) t("Hide system parts", "Ẩn thành phần hệ thống") else t("Show system parts", "Hiện thành phần hệ thống")) { all = !all }
                if (settings.apps.isNotEmpty()) Item(R.drawable.ic_close, t("Choose none", "Bỏ chọn hết")) { model.set { copy(apps = emptySet()) } }
            }
        },
    ) { padding ->
        val shown = apps?.filter { app ->
            val chosen = app.packages.any { it in settings.apps }
            if (wanted.isBlank()) all || chosen || !app.hidden else (listOf(app.name) + app.packages).any { wanted.trim() in it.lowercase() || it.contains(wanted.trim(), ignoreCase = true) }
        }
        LazyColumn(
            Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp, padding.calculateTopPadding() + 8.dp, 16.dp, padding.calculateBottomPadding() + 16.dp),
            verticalArrangement = Arrangement.spacedBy(ListItemDefaults.SegmentedGap),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            item("filter") {
                Column(READABLE.padding(bottom = 16.dp), Arrangement.spacedBy(12.dp)) {
                    FilterChoice(settings.appFilter) { model.set { copy(appFilter = it) } }
                    Search(wanted) { wanted = it }
                }
            }
            if (shown == null) item("wait") { Box(Modifier.padding(32.dp)) { CircularWavyProgressIndicator() } }
            itemsIndexed(shown.orEmpty(), { _, app -> app.packages.first() }) { i, app ->
                val chosen = app.packages.any { it in settings.apps }
                SegmentedListItem(
                    checked = chosen,
                    onCheckedChange = { on -> model.set { copy(apps = if (on) this.apps + app.packages else this.apps - app.packages.toSet()) } },
                    shapes = ListItemDefaults.segmentedShapes(i, shown!!.size),
                    modifier = READABLE,
                    colors = entryColors,
                    leadingContent = { AppIcon(app, icons) },
                    supportingContent = {
                        val others = app.packages.size - 1
                        Text(app.info.packageName + if (others > 0) t(" and $others more", " và $others app khác") else "", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    },
                    trailingContent = { Checkbox(chosen, null) },
                ) { Text(app.name, maxLines = 1, overflow = TextOverflow.Ellipsis) }
            }
        }
    }
}

@Composable
private fun FilterChoice(picked: AppFilter, onPick: (AppFilter) -> Unit) = Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
        for (each in AppFilter.entries) {
            SegmentedButton(picked == each, { onPick(each) }, SegmentedButtonDefaults.itemShape(each.ordinal, AppFilter.entries.size)) {
                Text(if (each == AppFilter.Exclude) t("All except", "Tất cả, trừ") else t("Only", "Chỉ"))
            }
        }
    }
    Text(
        if (picked == AppFilter.Exclude) {
            t("The chosen apps do not use the proxy.", "Các app được chọn không đi qua proxy.")
        } else {
            t("Only the chosen apps use the proxy.", "Chỉ các app được chọn đi qua proxy.")
        },
        Modifier.padding(horizontal = 16.dp), MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
    )
}

@Composable
private fun Search(text: String, onChange: (String) -> Unit) = TextField(
    text, onChange, Modifier.fillMaxWidth(),
    placeholder = { Text(t("Search", "Tìm kiếm")) },
    leadingIcon = { Icon(R.drawable.ic_search) },
    trailingIcon = if (text.isEmpty()) null else { { IconButton({ onChange("") }) { Icon(R.drawable.ic_close, t("Clear", "Xóa")) } } },
    singleLine = true,
    shape = CircleShape,
    colors = TextFieldDefaults.colors(
        focusedContainerColor = cardColor, unfocusedContainerColor = cardColor,
        focusedIndicatorColor = Color.Transparent, unfocusedIndicatorColor = Color.Transparent,
    ),
)

@Composable
private fun AppIcon(app: InstalledApp, known: LruCache<String, ImageBitmap>) {
    val packages = LocalContext.current.packageManager
    val name = app.info.packageName
    val icon by produceState(known[name], name) {
        if (value != null) return@produceState
        value = withContext(Dispatchers.IO) { app.info.loadIcon(packages).toBitmap(96, 96).asImageBitmap() }.also { known.put(name, it) }
    }
    val shown = icon
    if (shown == null) Spacer(Modifier.size(40.dp)) else Image(shown, null, Modifier.size(40.dp))
}
