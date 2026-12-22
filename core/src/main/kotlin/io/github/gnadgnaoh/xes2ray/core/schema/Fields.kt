package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.Text
import kotlinx.serialization.json.JsonPrimitive

/** Collects the fields of a section. [prefix] and [shown] apply to every field added through this builder. */
internal class Fields(
    private val all: MutableList<Field> = mutableListOf(),
    private val prefix: String = "",
    private val shown: (Here) -> Boolean = { true },
) {
    fun inside(prefix: String, shown: (Here) -> Boolean = { true }, block: Fields.() -> Unit) =
        Fields(all, this.prefix + prefix, and(shown)).block()

    fun add(
        path: String,
        name: Text,
        kind: Kind,
        help: Text? = null,
        hint: String = "",
        basic: Boolean = false,
        required: Boolean = false,
        shown: (Here) -> Boolean = { true },
    ) {
        all += Field(prefix + path, name, kind, basic, required, hint, help, and(shown))
    }

    private fun and(more: (Here) -> Boolean): (Here) -> Boolean = { shown(it) && more(it) }
}

internal fun fields(block: Fields.() -> Unit): List<Field> = mutableListOf<Field>().also { Fields(it).block() }

internal fun t(en: String, vi: String) = Text(en, vi)

/** A choice between plain values where leaving the key out means [byDefault]. */
internal fun choice(byDefault: String, vararg others: String, free: Boolean = false) = Kind.Choice(
    listOf(Option(null, t("$byDefault (default)", "$byDefault (mặc định)"))) + others.map { Option(JsonPrimitive(it), t(it, it)) },
    free,
)
