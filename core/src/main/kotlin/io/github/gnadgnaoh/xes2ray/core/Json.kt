package io.github.gnadgnaoh.xes2ray.core

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/** JSON used for everything the app stores or sends. */
val AppJson = Json {
    ignoreUnknownKeys = true
    encodeDefaults = false
    explicitNulls = false
}

@OptIn(ExperimentalSerializationApi::class)
val PrettyJson = Json(AppJson) {
    prettyPrint = true
    prettyPrintIndent = "  "
}

val EmptyObject = JsonObject(emptyMap())

/** Value at a dotted path such as `streamSettings.tlsSettings.serverName`, or null. */
fun JsonObject.at(path: String): JsonElement? {
    var here: JsonElement = this
    for (key in path.split('.')) {
        here = (here as? JsonObject)?.get(key) ?: return null
    }
    return here.takeUnless { it is JsonNull }
}

fun JsonObject.text(path: String): String? = (at(path) as? JsonPrimitive)?.contentOrNull

fun JsonObject.obj(path: String): JsonObject? = at(path) as? JsonObject

fun JsonObject.flag(path: String): Boolean = text(path) == "true"

/** Copy of this object with [value] at [path]. */
fun JsonObject.setting(path: String, value: JsonElement): JsonObject {
    val key = path.substringBefore('.')
    val rest = path.substringAfter('.', "")
    val next = if (rest.isEmpty()) value else (this[key] as? JsonObject ?: EmptyObject).setting(rest, value)
    return JsonObject(this + (key to next))
}

fun JsonObject.setting(path: String, value: String): JsonObject = setting(path, JsonPrimitive(value))

/**
 * Copy of this object without [path]. Objects left empty by that are removed as well, so clearing a
 * field gives back the JSON from before it was set.
 */
fun JsonObject.clearing(path: String): JsonObject {
    val key = path.substringBefore('.')
    val rest = path.substringAfter('.', "")
    val here = this[key] ?: return this
    if (rest.isEmpty()) return JsonObject(this - key)
    val next = (here as? JsonObject ?: return this).clearing(rest)
    return JsonObject(if (next.isEmpty()) this - key else this + (key to next))
}

/** Recursive merge: objects are merged key by key, anything else in [other] replaces the value here. */
fun JsonObject.merge(other: JsonObject): JsonObject {
    val out = LinkedHashMap(this)
    for ((key, theirs) in other) {
        val ours = out[key]
        when {
            theirs is JsonNull -> out.remove(key)
            ours is JsonObject && theirs is JsonObject -> out[key] = ours.merge(theirs)
            else -> out[key] = theirs
        }
    }
    return JsonObject(out)
}

fun json(vararg entries: Pair<String, Any?>): JsonObject = JsonObject(
    buildMap { for ((key, value) in entries) if (value != null) put(key, toJson(value)) },
)

fun jsonList(vararg items: Any): JsonArray = JsonArray(items.map(::toJson))

private fun toJson(value: Any): JsonElement = when (value) {
    is JsonElement -> value
    is String -> JsonPrimitive(value)
    is Boolean -> JsonPrimitive(value)
    is Number -> JsonPrimitive(value)
    is Collection<*> -> JsonArray(value.map { toJson(requireNotNull(it)) })
    is Map<*, *> -> JsonObject(value.entries.associate { (k, v) -> k.toString() to toJson(requireNotNull(v)) })
    else -> error("no JSON form for ${value::class}")
}
