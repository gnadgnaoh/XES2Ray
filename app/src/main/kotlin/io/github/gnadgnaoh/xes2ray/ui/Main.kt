package io.github.gnadgnaoh.xes2ray.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Scaffold
import androidx.compose.material3.ShortNavigationBar
import androidx.compose.material3.ShortNavigationBarItem
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation3.runtime.NavKey
import androidx.navigation3.runtime.entryProvider
import androidx.navigation3.runtime.rememberNavBackStack
import androidx.navigation3.ui.NavDisplay
import io.github.gnadgnaoh.xes2ray.Model
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.model.Library
import io.github.gnadgnaoh.xes2ray.data.News
import kotlinx.coroutines.flow.collectLatest
import kotlinx.serialization.Serializable

/** Every page there is. */
@Serializable
sealed interface Place : NavKey {
    @Serializable
    data object Main : Place

    /** For the server with this id, or for a new one. */
    @Serializable
    data class Editor(val server: String?) : Place

    @Serializable
    data object Apps : Place

    @Serializable
    data object Networks : Place

    @Serializable
    data object Rules : Place

    /** For the rule at this place in the list, or for a new one. */
    @Serializable
    data class EditRule(val index: Int?) : Place

    @Serializable
    data object Dns : Place

    @Serializable
    data object Log : Place

    @Serializable
    data object About : Place

    @Serializable
    data object Licences : Place
}

private enum class Tab { Home, Servers, Settings }

@Composable
fun Screens(model: Model) {
    // The file with everything is read in no time.
    val library = model.store.library.collectAsStateWithLifecycle().value ?: return
    val stack = rememberNavBackStack(Place.Main)
    fun go(place: Place) {
        if (stack.lastOrNull() != place) stack += place
    }
    fun back() {
        if (stack.size > 1) stack.removeAt(stack.lastIndex)
    }
    Box {
        NavDisplay(
            stack, onBack = ::back,
            entryProvider = entryProvider {
                entry<Place.Main> { Tabs(model, library, ::go) }
                entry<Place.Editor> { Editor(model, library, it.server, ::back) }
                entry<Place.Apps> { Apps(model, library, ::back) }
                entry<Place.Networks> { NetworksPage(model, library, ::back) }
                entry<Place.Rules> { Rules(model, library, ::go, ::back) }
                entry<Place.EditRule> { EditRule(model, library, it.index, ::back) }
                entry<Place.Dns> { EditDns(model, library, ::back) }
                entry<Place.Log> { Log(model, library, ::back) }
                entry<Place.About> { About(::go, ::back) }
                entry<Place.Licences> { Licences(::back) }
            },
        )
        Newsreader(model, Modifier.align(Alignment.BottomCenter).navigationBarsPadding().padding(bottom = 72.dp))
    }
}

@Composable
private fun Tabs(model: Model, library: Library, go: (Place) -> Unit) {
    var tab by rememberSaveable { mutableStateOf(Tab.Home) }
    BackHandler(tab != Tab.Home) { tab = Tab.Home }
    Scaffold(
        bottomBar = {
            ShortNavigationBar {
                for (each in Tab.entries) {
                    val (name, icon, filled) = when (each) {
                        Tab.Home -> Triple(t("Home", "Trang chính"), R.drawable.ic_home, R.drawable.ic_home_filled)
                        Tab.Servers -> Triple(t("Servers", "Máy chủ"), R.drawable.ic_servers, R.drawable.ic_servers_filled)
                        Tab.Settings -> Triple(t("Settings", "Cài đặt"), R.drawable.ic_settings, R.drawable.ic_settings_filled)
                    }
                    ShortNavigationBarItem(tab == each, { tab = each }, { Icon(if (tab == each) filled else icon) }, { Text(name) })
                }
            }
        },
    ) { padding ->
        // The pages have bars of their own at the top.
        val direction = LocalLayoutDirection.current
        val rest = PaddingValues(padding.calculateStartPadding(direction), 0.dp, padding.calculateEndPadding(direction), padding.calculateBottomPadding())
        Box(Modifier.fillMaxSize().padding(rest)) {
            when (tab) {
                Tab.Home -> Home(model, library, go) { tab = Tab.Servers }
                Tab.Servers -> Servers(model, library, go)
                Tab.Settings -> SettingsPage(model, library, go)
            }
        }
    }
}

/** Shows [Model.news]. */
@Composable
private fun Newsreader(model: Model, modifier: Modifier) {
    val bar = remember { SnackbarHostState() }
    var important by remember { mutableStateOf<News?>(null) }
    val vietnamese = isVietnamese
    LaunchedEffect(vietnamese) {
        model.news.collectLatest {
            if (it.details.isNotEmpty()) {
                important = it
                return@collectLatest
            }
            val undo = it.undo
            val answer = bar.showSnackbar(
                it.text.get(vietnamese), if (undo == null) null else if (vietnamese) "Hoàn tác" else "Undo",
                duration = if (undo == null) SnackbarDuration.Short else SnackbarDuration.Long,
            )
            if (answer == SnackbarResult.ActionPerformed) undo?.invoke()
        }
    }
    SnackbarHost(bar, modifier)
    important?.let { news ->
        val close = { important = null }
        AlertDialog(
            close,
            confirmButton = { TextButton(close) { Text("OK") } },
            title = { Text(news.text.here) },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) { for (line in news.details) Text(line.here) } },
        )
    }
}
