package io.github.gnadgnaoh.xes2ray.ui

import android.text.format.Formatter
import androidx.compose.runtime.Composable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import io.github.gnadgnaoh.xes2ray.core.Text
import java.util.Locale

val isVietnamese: Boolean
    @Composable @ReadOnlyComposable get() = LocalConfiguration.current.locales[0].language == "vi"

/** The one that the user understands. */
@Composable
@ReadOnlyComposable
fun t(en: String, vi: String): String = if (isVietnamese) vi else en

val Text.here: String
    @Composable @ReadOnlyComposable get() = get(isVietnamese)

@Composable
@ReadOnlyComposable
fun bytes(count: Long): String = Formatter.formatShortFileSize(LocalContext.current, count)

/** The flag of the country with these two letters. */
fun flag(code: String): String = code.map { Character.toChars(it - 'A' + 0x1F1E6) }.joinToString("") { String(it) }

@Composable
@ReadOnlyComposable
fun country(code: String): String {
    @Suppress("DEPRECATION") // Its successor is not in Android 8.
    return "${flag(code)} ${Locale("", code).getDisplayCountry(LocalConfiguration.current.locales[0])}"
}
