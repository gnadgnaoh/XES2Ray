package io.github.gnadgnaoh.xes2ray.ui

import androidx.activity.compose.BackHandler
import androidx.annotation.DrawableRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularWavyProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import io.github.gnadgnaoh.xes2ray.R

/** Lines longer than this are hard to read. */
val READABLE = Modifier.widthIn(max = 640.dp)

/** Colours of the page and of everything that lies on it, as in the settings of Android 16. */
val pageColor @Composable get() = MaterialTheme.colorScheme.surfaceContainer
val cardColor @Composable get() = MaterialTheme.colorScheme.surfaceBright
val entryColors @Composable get() = ListItemDefaults.segmentedColors(cardColor)
val barColors @Composable get() = TopAppBarDefaults.topAppBarColors(pageColor, scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh)

@Composable
fun Icon(@DrawableRes image: Int, description: String? = null, modifier: Modifier = Modifier) =
    Icon(painterResource(image), description, modifier)

/** A page that lies on top of another one. */
@Composable
fun Page(title: String, back: () -> Unit, actions: @Composable RowScope.() -> Unit = {}, content: @Composable (PaddingValues) -> Unit) {
    val scroll = TopAppBarDefaults.pinnedScrollBehavior()
    Scaffold(
        Modifier.nestedScroll(scroll.nestedScrollConnection),
        topBar = {
            TopAppBar(
                { Text(title) },
                navigationIcon = { IconButton(back) { Icon(R.drawable.ic_back, t("Back", "Quay lại")) } },
                actions = actions,
                colors = barColors,
                scrollBehavior = scroll,
            )
        },
        containerColor = pageColor,
        content = content,
    )
}

/** Everything on a page that is short enough to be there at once. */
@Composable
fun Contents(padding: PaddingValues, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(padding).padding(16.dp),
        Arrangement.spacedBy(24.dp), Alignment.CenterHorizontally,
    ) { Column(READABLE, Arrangement.spacedBy(24.dp), content = content) }
}

/** A page on which the user changes something and then saves it. */
@Composable
fun EditPage(
    title: String,
    changed: Boolean,
    back: () -> Unit,
    save: () -> Unit,
    saving: Boolean = false,
    actions: @Composable RowScope.() -> Unit = {},
    content: @Composable ColumnScope.() -> Unit,
) {
    var leaving by rememberSaveable { mutableStateOf(false) }
    BackHandler(changed) { leaving = true }
    Page(
        title, { if (changed) leaving = true else back() },
        actions = {
            actions()
            TextButton(save, enabled = !saving) { if (saving) CircularWavyProgressIndicator(Modifier.size(24.dp)) else Text(t("Save", "Lưu")) }
        },
    ) { Contents(it, Modifier.imePadding(), content) }
    if (leaving) {
        Question(
            t("Discard the changes?", "Bỏ các thay đổi?"), t("They have not been saved.", "Những gì bạn vừa sửa chưa được lưu."),
            t("Discard", "Bỏ"), t("Go on editing", "Sửa tiếp"), { leaving = false }, back,
        )
    }
}

/** Entries that belong together. */
@Composable
fun Group(title: String? = null, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (title != null) GroupTitle(title)
        Column(Modifier.clip(MaterialTheme.shapes.largeIncreased), Arrangement.spacedBy(ListItemDefaults.SegmentedGap), content = content)
    }
}

@Composable
fun GroupTitle(title: String, modifier: Modifier = Modifier) =
    Text(title, modifier.padding(horizontal = 16.dp), MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.titleSmallEmphasized)

/** Something to know about what follows. */
@Composable
fun Note(text: String) =
    Text(text, Modifier.padding(horizontal = 16.dp), MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)

@Composable
fun Entry(
    title: String,
    text: String? = null,
    @DrawableRes icon: Int? = null,
    enabled: Boolean = true,
    trailing: @Composable (() -> Unit)? = null,
    onClick: () -> Unit,
) = ListItem(
    onClick,
    enabled = enabled,
    leadingContent = icon?.let { { Icon(it) } },
    supportingContent = text?.let { { Text(it) } },
    trailingContent = trailing,
    colors = entryColors,
) { Text(title) }

@Composable
fun SwitchEntry(title: String, text: String? = null, @DrawableRes icon: Int? = null, checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) =
    ListItem(
        checked, onChange,
        enabled = enabled,
        leadingContent = icon?.let { { Icon(it) } },
        supportingContent = text?.let { { Text(it) } },
        trailingContent = { Switch(checked, null, enabled = enabled) },
        // The switch says enough. Only what was picked from a list should stand out.
        colors = MaterialTheme.colorScheme.run {
            ListItemDefaults.segmentedColors(
                cardColor, selectedContainerColor = cardColor, selectedContentColor = onSurface, selectedLeadingContentColor = onSurfaceVariant,
                selectedTrailingContentColor = onSurfaceVariant, selectedSupportingContentColor = onSurfaceVariant,
            )
        },
        shapes = ListItemDefaults.shapes(selectedShape = RectangleShape),
    ) { Text(title) }

/** One of the things to pick from. */
class Choice<T>(val value: T, val name: String, val help: String? = null)

/** Shows what is picked, and all [choices] after a tap. */
@Composable
fun <T> ChoiceEntry(title: String, @DrawableRes icon: Int? = null, choices: List<Choice<T>>, picked: T, help: String? = null, onPick: (T) -> Unit) {
    var open by rememberSaveable { mutableStateOf(false) }
    Entry(title, choices.find { it.value == picked }?.name, icon) { open = true }
    if (open) {
        ChoiceDialog(title, choices, picked, help, { open = false }) {
            open = false
            onPick(it)
        }
    }
}

@Composable
fun <T> ChoiceDialog(title: String, choices: List<Choice<T>>, picked: T, help: String? = null, close: () -> Unit, onPick: (T) -> Unit) = AlertDialog(
    close,
    confirmButton = { TextButton(close) { Text(t("Cancel", "Hủy")) } },
    title = { Text(title) },
    text = {
        Column(Modifier.verticalScroll(rememberScrollState()).selectableGroup(), Arrangement.spacedBy(4.dp)) {
            if (help != null) Text(help, Modifier.padding(bottom = 8.dp))
            for (choice in choices) {
                Row(
                    Modifier.fillMaxWidth().clip(MaterialTheme.shapes.medium)
                        .selectable(choice.value == picked, role = Role.RadioButton) { onPick(choice.value) }.padding(vertical = 10.dp),
                    Arrangement.spacedBy(16.dp), Alignment.CenterVertically,
                ) {
                    RadioButton(choice.value == picked, null)
                    Column {
                        Text(choice.name, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyLarge)
                        if (choice.help != null) Text(choice.help, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }
    },
)

/** Asks before something happens that cannot be taken back. */
@Composable
fun Question(title: String, text: String, yes: String, no: String = t("Cancel", "Hủy"), close: () -> Unit, onYes: () -> Unit) = AlertDialog(
    close,
    confirmButton = { TextButton({ close(); onYes() }) { Text(yes) } },
    dismissButton = { TextButton(close) { Text(no) } },
    title = { Text(title) },
    text = { Text(text) },
)

/** Unfolds [text] after a tap, as only few people want to read it. */
@Composable
fun Details(text: String) {
    var open by rememberSaveable { mutableStateOf(false) }
    Text(
        if (open) text else t("Show details", "Xem chi tiết"),
        Modifier.clip(MaterialTheme.shapes.small).clickable { open = !open }.padding(vertical = 4.dp),
        style = if (open) MaterialTheme.typography.bodySmall else MaterialTheme.typography.labelLarge,
    )
}
