package io.github.gnadgnaoh.xes2ray.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import io.github.gnadgnaoh.xes2ray.BuildConfig
import io.github.gnadgnaoh.xes2ray.R
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.data.isNewerThan
import io.github.gnadgnaoh.xes2ray.data.newestVersion
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Something this app is made of. */
private class Part(val name: String, val licence: String, val address: String)

private val parts = listOf(
    Part("Xray-core ${BuildConfig.XRAY}", "MPL-2.0", "https://github.com/XTLS/Xray-core"),
    Part("bpf2socks ${BuildConfig.BPF2SOCKS}", "GPL-3.0", "https://github.com/Asterisk4Magisk/bpf2socks"),
    Part("hev-socks5-tunnel ${BuildConfig.HEV}", "MIT", "https://github.com/heiher/hev-socks5-tunnel"),
    Part("Jetpack Compose, AndroidX", "Apache-2.0", "https://developer.android.com/jetpack/androidx"),
    Part("Kotlin", "Apache-2.0", "https://kotlinlang.org"),
    Part("ZXing", "Apache-2.0", "https://github.com/zxing/zxing"),
    Part("Material Symbols", "Apache-2.0", "https://fonts.google.com/icons"),
)

private const val PROJECT = "https://github.com/gnadgnaoh/XES2Ray"

@Composable
fun About(go: (Place) -> Unit, back: () -> Unit) {
    val context = LocalContext.current
    Page(t("About", "Giới thiệu"), back) { padding ->
        Contents(padding) {
            Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(4.dp), Alignment.CenterHorizontally) {
                Text("XES2Ray", style = MaterialTheme.typography.headlineMedium)
                Text(t("Version ${BuildConfig.VERSION_NAME}", "Phiên bản ${BuildConfig.VERSION_NAME}"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("${nameOf(Core.Xes2ray)} ${BuildConfig.CORE}", color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    t("Free software under the GNU GPL 3. It comes without any warranty.", "Phần mềm tự do theo giấy phép GNU GPL 3, không kèm bảo hành."),
                    color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyMedium,
                )
            }
            Group {
                NewVersion { open(context, "$PROJECT/releases") }
                Entry(t("Source code", "Mã nguồn"), PROJECT.removePrefix("https://"), R.drawable.ic_code) { open(context, PROJECT) }
                Entry(t("Report a problem", "Báo lỗi"), t("On GitHub, best with the log", "Trên GitHub, nên kèm nhật ký"), R.drawable.ic_error) { open(context, "$PROJECT/issues") }
            }
            Group(t("Made with", "Thành phần sử dụng")) {
                for (part in parts) Entry(part.name, part.licence) { open(context, part.address) }
                Entry(t("All licences", "Toàn văn giấy phép"), t("Also of what these are made of", "Gồm cả thư viện bên trong các thành phần trên")) { go(Place.Licences) }
            }
        }
    }
}

/** The texts that have to come with everything that is in the app. */
@Composable
fun Licences(back: () -> Unit) {
    val context = LocalContext.current
    val paragraphs by produceState(emptyList<String>()) {
        val text = withContext(Dispatchers.IO) { context.assets.open("licences.txt").reader().use { it.readText() } }
        // Their lines are made for wider screens.
        value = text.replace(Regex("(?m)^(@@ .*)$"), "$1\n").split(Regex("\n\\s*\n")).filter { it.isNotBlank() }.map { it.trim().replace(Regex("\\s*\n\\s*"), " ") }
    }
    Page(t("Licences", "Giấy phép"), back) { padding ->
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp, padding.calculateTopPadding(), 16.dp, padding.calculateBottomPadding() + 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(paragraphs) {
                if (it.startsWith("@@ ")) {
                    Text(it.drop(3), Modifier.padding(top = 16.dp), style = MaterialTheme.typography.titleMedium)
                } else {
                    Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

/** Only looks for one when the user wants to know. */
@Composable
private fun NewVersion(show: () -> Unit) {
    val scope = rememberCoroutineScope()
    val nothing = t("Looks on GitHub", "Tìm trên GitHub")
    var found by rememberSaveable { mutableStateOf<String?>(null) }
    var text by rememberSaveable { mutableStateOf(nothing) }
    val none = t("This is the newest one", "Đang dùng bản mới nhất")
    val some = t("There is %s. Tap to get it.", "Đã có bản %s, chạm để tải.")
    val problem = t("GitHub does not answer", "Không kết nối được GitHub")
    Entry(t("New version", "Bản mới"), text, R.drawable.ic_refresh) {
        if (found != null) return@Entry show()
        scope.launch {
            text = "…"
            text = try {
                found = newestVersion("XES2Ray/${BuildConfig.VERSION_NAME}")?.takeIf { it.isNewerThan(BuildConfig.VERSION_NAME) }
                found?.let { some.format(it) } ?: none
            } catch (_: IOException) {
                problem
            }
        }
    }
}

private fun open(context: Context, address: String) = try {
    context.startActivity(Intent(Intent.ACTION_VIEW, address.toUri()))
} catch (_: ActivityNotFoundException) {
    // There is no browser.
}
