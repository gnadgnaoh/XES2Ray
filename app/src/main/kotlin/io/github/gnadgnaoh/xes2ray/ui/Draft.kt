package io.github.gnadgnaoh.xes2ray.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.clearing
import io.github.gnadgnaoh.xes2ray.core.schema.Field
import io.github.gnadgnaoh.xes2ray.core.schema.Kind
import io.github.gnadgnaoh.xes2ray.core.schema.Parsed
import io.github.gnadgnaoh.xes2ray.core.setting
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.serializer

/** Something while the user changes it. */
class Draft<T>(private val before: T) {
    var now by mutableStateOf(before)

    /** What is in a text box, as long as that is not just the value of its field. By the path of the field. */
    private val typed = mutableStateMapOf<String, String>()

    /** Paths of the fields with a text that means nothing. */
    private val wrong = mutableStateMapOf<String, Unit>()
    val bad: Set<String> get() = wrong.keys

    val isChanged: Boolean get() = now != before || wrong.isNotEmpty()

    fun text(path: String, kind: Kind, value: JsonElement?): String = typed[path] ?: value?.let(kind::show).orEmpty()

    /** Calls [set] if [text] can be used. A blank one removes the value. */
    fun type(path: String, kind: Kind, text: String, set: (JsonElement?) -> Unit) {
        typed[path] = text
        val parsed = if (text.isBlank()) null else kind.read(text)
        if (parsed is Parsed.Bad) {
            wrong[path] = Unit
            return
        }
        wrong -= path
        set((parsed as Parsed.Ok?)?.value)
    }

    /** The box at [path] shows its value again, if it has one that can be used. */
    fun finish(path: String) {
        if (path !in wrong) typed -= path
    }

    /** Forgets what was typed in all fields whose path begins with [path]. */
    fun forget(path: String) {
        for (each in typed.keys.filter { it.startsWith(path) }) typed -= each
        for (each in wrong.keys.filter { it.startsWith(path) }) wrong -= each
    }

    @Serializable
    private class Saved<T>(val before: T, val now: T, val typed: Map<String, String>, val wrong: Set<String>)

    companion object {
        fun <T> saver(kind: KSerializer<T>): Saver<Draft<T>, String> {
            val format = Saved.serializer(kind)
            return Saver(
                { AppJson.encodeToString(format, Saved(it.before, it.now, it.typed.toMap(), it.wrong.keys.toSet())) },
                { text ->
                    val saved = AppJson.decodeFromString(format, text)
                    Draft(saved.before).apply {
                        now = saved.now
                        typed += saved.typed
                        wrong += saved.wrong.associateWith { }
                    }
                },
            )
        }
    }
}

/** A draft that begins as [start] and outlives a turn of the screen. */
@Composable
inline fun <reified T> rememberDraft(crossinline start: () -> T): Draft<T> = rememberSaveable(saver = Draft.saver(serializer<T>())) { Draft(start()) }

/** This object with [value] in [field], or without that field. */
fun JsonObject.with(field: Field, value: JsonElement?): JsonObject = if (value == null) clearing(field.path) else setting(field.path, value)
