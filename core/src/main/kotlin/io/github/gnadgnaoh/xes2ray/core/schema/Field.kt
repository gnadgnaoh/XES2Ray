package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.clearing
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.setting
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** The object a field lives in, and the whole outbound around it. */
class Here(val outbound: JsonObject, val scope: JsonObject)

/**
 * One setting of a server.
 *
 * [path] is relative to the scope of its section, [hint] is the value the core uses when the field is
 * left empty, or an example if that is not possible, and [basic] fields are the ones shown at once.
 */
class Field(
    val path: String,
    val name: Text,
    val kind: Kind,
    val basic: Boolean = false,
    val required: Boolean = false,
    val hint: String = "",
    val help: Text? = null,
    val shown: (Here) -> Boolean = { true },
)

/** Fields that belong together. [scope] is the path of the object they live in, "" for the outbound itself. */
class Section(
    val id: String,
    val title: Text,
    val scope: String,
    val fields: List<Field>,
    val shown: (JsonObject) -> Boolean = { true },
) {
    fun here(outbound: JsonObject) = Here(outbound, scoped(outbound) ?: EmptyObject)

    fun value(outbound: JsonObject, field: Field): JsonElement? = scoped(outbound)?.at(field.path)

    fun set(outbound: JsonObject, field: Field, value: JsonElement?): JsonObject {
        val path = if (scope.isEmpty()) field.path else "$scope.${field.path}"
        return if (value == null) outbound.clearing(path) else outbound.setting(path, value)
    }

    private fun scoped(outbound: JsonObject) = if (scope.isEmpty()) outbound else outbound.obj(scope)
}
