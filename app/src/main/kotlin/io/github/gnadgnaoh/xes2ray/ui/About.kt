package io.github.gnadgnaoh.xes2ray.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import io.github.gnadgnaoh.xes2ray.BuildConfig
import io.github.gnadgnaoh.xes2ray.R

/** Something this app is made of. */
private class Part(val name: String, val licence: String, val address: String)

private val parts = listOf(
    Part("Xray-core ${BuildConfig.XRAY}", "MPL-2.0", "https://github.com/XTLS/Xray-core"),
    Part("bpf2socks ${BuildConfig.BPF2SOCKS}", "GPL-3.0", "https://github.com/Asterisk4Magisk/bpf2socks"),
    Part("Jetpack Compose, AndroidX", "Apache-2.0", "https://developer.android.com/jetpack/androidx"),
    Part("Kotlin", "Apache-2.0", "https://kotlinlang.org"),
    Part("ZXing", "Apache-2.0", "https://github.com/zxing/zxing"),
    Part("Material Symbols", "Apache-2.0", "https://fonts.google.com/icons"),
)

private const val PROJECT = "https://github.com/gnadgnaoh/XES2Ray"

@Composable
fun About(back: () -> Unit) {
    val context = LocalContext.current
    Page(t("About", "Giới thiệu"), back) { padding ->
        Contents(padding) {
            Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(4.dp), Alignment.CenterHorizontally) {
                Text("XES2Ray", style = MaterialTheme.typography.headlineMedium)
                Text(t("Version ${BuildConfig.VERSION_NAME}", "Phiên bản ${BuildConfig.VERSION_NAME}"), color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    t("Free software under the GNU GPL 3. It comes without any warranty.", "Phần mềm tự do theo giấy phép GNU GPL 3, không kèm bảo hành."),
                    color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyMedium,
                )
            }
            Group {
                Entry(t("Source code", "Mã nguồn"), PROJECT.removePrefix("https://"), R.drawable.ic_code) { open(context, PROJECT) }
                Entry(t("Report a problem", "Báo lỗi"), t("On GitHub, best with the log", "Trên GitHub, nên kèm nhật ký"), R.drawable.ic_error) { open(context, "$PROJECT/issues") }
            }
            Group(t("Made with", "Thành phần sử dụng")) {
                for (part in parts) Entry(part.name, part.licence) { open(context, part.address) }
            }
        }
    }
}

private fun open(context: Context, address: String) = try {
    context.startActivity(Intent(Intent.ACTION_VIEW, address.toUri()))
} catch (_: ActivityNotFoundException) {
    // There is no browser.
}
