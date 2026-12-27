package io.github.gnadgnaoh.xes2ray.ui

import android.text.format.DateUtils
import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyItemScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.CircularWavyProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedListItem
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.check.Check
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.core.model.Server
import io.github.gnadgnaoh.xes2ray.core.model.Subscription
import io.github.gnadgnaoh.xes2ray.core.schema.summaryOf

@Composable
fun Servers(model: Model, library: Library, go: (Place) -> Unit) {
    val tested by model.checks.running.collectAsStateWithLifecycle()
    val read by model.subscriptions.running.collectAsStateWithLifecycle()
    val withNearby = rememberNearbyPermission(library)
    var shared by rememberSaveable { mutableStateOf<String?>(null) }
    var edited by rememberSaveable { mutableStateOf<String?>(null) }
    val groups = remember(library.servers, library.subscriptions) {
        val servers = library.servers.groupBy { it.subscription }
        listOf(null to servers[null].orEmpty()) + library.subscriptions.map { it to servers[it.id].orEmpty() }
    }
    val scroll = TopAppBarDefaults.pinnedScrollBehavior()
    Scaffold(
        Modifier.nestedScroll(scroll.nestedScrollConnection),
        topBar = {
            TopAppBar(
                { Text(t("Servers", "Máy chủ")) },
                actions = {
                    if (library.servers.isNotEmpty()) {
                        IconButton({ model.test(library.servers, withNearby) }) { Icon(R.drawable.ic_speed, t("Test all", "Thử tất cả")) }
                        ListMenu(model, library, withNearby)
                    }
                },
                colors = barColors,
                scrollBehavior = scroll,
            )
        },
        containerColor = pageColor,
        floatingActionButton = { AddMenu(model, go) },
    ) { padding ->
        if (library.servers.isEmpty() && library.subscriptions.isEmpty()) return@Scaffold Nothing(padding)
        LazyColumn(
            Modifier.fillMaxSize(),
            // The last server must not be hidden behind the button.
            contentPadding = PaddingValues(16.dp, padding.calculateTopPadding() + 8.dp, 16.dp, padding.calculateBottomPadding() + 104.dp),
            verticalArrangement = Arrangement.spacedBy(ListItemDefaults.SegmentedGap),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            for ((subscription, servers) in groups) {
                if (subscription != null) {
                    item(subscription.id) { SubscriptionHeader(model, subscription, servers, subscription.id in read, withNearby) { edited = subscription.id } }
                }
                itemsIndexed(servers, { _, server -> server.id }) { i, server ->
                    ServerRow(model, library, server, i, servers.size, server.id in tested, withNearby, go) { shared = server.id }
                }
            }
        }
    }
    library.servers.find { it.id == shared }?.let { ShareSheet(it) { shared = null } }
    library.subscriptions.find { it.id == edited }?.let { SubscriptionDialog(model, it) { edited = null } }
}

@Composable
private fun Nothing(padding: PaddingValues) =
    Column(Modifier.fillMaxSize().padding(padding).padding(32.dp), Arrangement.spacedBy(12.dp, Alignment.CenterVertically), Alignment.CenterHorizontally) {
        Icon(R.drawable.ic_servers, modifier = Modifier.size(48.dp))
        Text(t("There is no server yet", "Chưa có máy chủ nào"), style = MaterialTheme.typography.titleLarge)
        Text(
            t("Copy a vless:// link or the address of a subscription, then tap + and choose Paste.", "Hãy sao chép link vless:// hoặc địa chỉ gói đăng ký, rồi bấm + và chọn Dán."),
            textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }

private fun Model.test(servers: List<Server>, withNearby: WithNearby) = withNearby(servers) { checks.start(servers.map { it.id }) }

@Composable
private fun ListMenu(model: Model, library: Library, withNearby: WithNearby) = Menu(t("Options", "Tùy chọn")) {
    Item(R.drawable.ic_bolt, t("Fastest first", "Xếp nhanh nhất lên đầu")) {
        model.undoable(Text("Sorted", "Đã sắp xếp")) { before ->
            before.copy(servers = before.servers.sortedBy { before.checks[it.id]?.delay ?: Int.MAX_VALUE })
        }
    }
    if (library.servers.size > 1) Item(R.drawable.ic_speed, t("Use the fastest one", "Dùng máy nhanh nhất")) { withNearby(library.servers, model::useFastest) }
    val failing = library.servers.filter { library.checks[it.id]?.problem != null }
    if (failing.isNotEmpty()) {
        Item(R.drawable.ic_delete, t("Delete the failing ones (${failing.size})", "Xóa máy chủ lỗi (${failing.size})")) {
            model.delete(failing.map { it.id }.toSet())
        }
    }
}

@Composable
private fun LazyItemScope.SubscriptionHeader(
    model: Model,
    subscription: Subscription,
    servers: List<Server>,
    reading: Boolean,
    withNearby: WithNearby,
    edit: () -> Unit,
) {
    val context = LocalContext.current
    Row(READABLE.fillMaxWidth().animateItem().padding(start = 16.dp, top = 20.dp, bottom = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f), Arrangement.spacedBy(4.dp)) {
            Text(subscription.name, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.titleSmallEmphasized)
            val used = subscription.used?.let { used -> subscription.total?.let { t("${bytes(used)} of ${bytes(it)}", "${bytes(used)} trên ${bytes(it)}") } ?: bytes(used) }
            val ends = subscription.ends?.let { DateUtils.formatDateTime(context, it, DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_NUMERIC_DATE) }
                ?.let { t("until $it", "đến $it") }
            val read = t("read ", "cập nhật ") + DateUtils.getRelativeTimeSpanString(subscription.updated)
            Text(
                listOfNotNull(used, ends, read.takeIf { subscription.updated > 0 }).joinToString(" · "),
                color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
            )
            subscription.used?.let { used -> subscription.total?.let { total -> LinearProgressIndicator({ (used.toFloat() / total).coerceIn(0f, 1f) }, Modifier.fillMaxWidth()) } }
        }
        IconButton({ model.subscriptions.update(subscription) }, enabled = !reading) {
            if (reading) CircularWavyProgressIndicator(Modifier.size(24.dp)) else Icon(R.drawable.ic_refresh, t("Read again", "Cập nhật"))
        }
        Menu(t("Options for ${subscription.name}", "Tùy chọn của ${subscription.name}")) {
            Item(R.drawable.ic_speed, t("Test all", "Thử tất cả")) { model.test(servers, withNearby) }
            Item(R.drawable.ic_edit, t("Edit", "Sửa"), edit)
            Item(R.drawable.ic_delete, t("Delete", "Xóa")) { model.undoable(Text("Deleted", "Đã xóa")) { it.minus(subscription) } }
        }
    }
}

@Composable
private fun LazyItemScope.ServerRow(
    model: Model,
    library: Library,
    server: Server,
    index: Int,
    count: Int,
    testing: Boolean,
    withNearby: WithNearby,
    go: (Place) -> Unit,
    share: () -> Unit,
) {
    val check = library.checks[server.id]
    val via = library.servers.find { it.id == server.via }?.name
    SegmentedListItem(
        selected = library.selected == server.id,
        onClick = { model.store.change { it.copy(selected = server.id) } },
        shapes = ListItemDefaults.segmentedShapes(index, count),
        modifier = READABLE.animateItem(),
        colors = entryColors,
        supportingContent = {
            val about = check?.country?.let { "${flag(it)} " }.orEmpty() +
                listOfNotNull(
                    summaryOf(server.outbound), via?.let { t("through $it", "qua $it") },
                    t("does not stand in", "không thay máy khác").takeIf { library.settings.standIns && !server.standsIn },
                ).joinToString(" · ")
            val error = MaterialTheme.colorScheme.error
            Text(
                buildAnnotatedString {
                    append(about)
                    check?.problem?.let { withStyle(SpanStyle(error)) { append("\n" + it.get(isVietnamese)) } }
                },
            )
        },
        trailingContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (testing) CircularWavyProgressIndicator(Modifier.size(24.dp)) else if (check?.delay != null) Delay(check)
                Menu(t("Options for ${server.name}", "Tùy chọn của ${server.name}")) {
                    Item(R.drawable.ic_speed, t("Test", "Thử")) { model.test(listOf(server), withNearby) }
                    Item(R.drawable.ic_edit, t("Edit", "Sửa")) { go(Place.Editor(server.id)) }
                    Item(R.drawable.ic_share, t("Share", "Chia sẻ"), share)
                    Item(R.drawable.ic_copy, t("Duplicate", "Nhân bản")) { model.duplicate(server) }
                    Item(R.drawable.ic_delete, t("Delete", "Xóa")) { model.delete(setOf(server.id)) }
                }
            }
        },
    ) { Text(server.name, maxLines = 2, overflow = TextOverflow.Ellipsis) }
}

@Composable
private fun Delay(check: Check) {
    val delay = check.delay ?: return
    val colors = MaterialTheme.colorScheme
    Text("$delay ms", color = if (delay < 300) colors.primary else colors.tertiary, style = MaterialTheme.typography.labelLarge)
}

class MenuScope(val close: () -> Unit)

/** Three dots that open a menu. [name] is for those who cannot see them. */
@Composable
fun Menu(name: String, content: @Composable MenuScope.() -> Unit) {
    var open by remember { mutableStateOf(false) }
    val scope = remember { MenuScope { open = false } }
    IconButton({ open = true }) {
        Icon(R.drawable.ic_more, name)
        DropdownMenu(open, { open = false }) { scope.content() }
    }
}

@Composable
fun MenuScope.Item(@DrawableRes icon: Int, name: String, onClick: () -> Unit) = DropdownMenuItem(
    { Text(name) },
    {
        close()
        onClick()
    },
    leadingIcon = { Icon(icon) },
)
