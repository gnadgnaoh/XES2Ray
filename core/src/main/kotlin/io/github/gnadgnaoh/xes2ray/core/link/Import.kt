package io.github.gnadgnaoh.xes2ray.core.link

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.text
import java.util.Base64
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** Servers found in a piece of text, and one line about each thing that could not be used. */
class Found(val servers: List<Imported>, val failures: List<Text>)

/** Reads links (one per line), the base64 body of a subscription, or Xray JSON. */
fun readServers(text: String): Found {
    val content = text.trim().removePrefix("\uFEFF")
    if (content.startsWith("{") || content.startsWith("[")) return fromJson(content)
    if ("://" !in content) {
        val decoded = decodeBase64(content)
        if (decoded != null && "://" in decoded) return fromLines(decoded)
    }
    return fromLines(content)
}

private fun fromLines(text: String): Found {
    val servers = mutableListOf<Imported>()
    val failures = mutableListOf<Text>()
    for (line in text.lines().map(String::trim)) {
        if ("://" !in line) continue
        try {
            if (!line.startsWith(VlessLink.SCHEME, ignoreCase = true)) {
                val scheme = line.substringBefore("://").take(20)
                throw BadLink(Text("$scheme:// links are not supported yet", "Chưa hỗ trợ link $scheme://"))
            }
            servers += VlessLink.read(line)
        } catch (e: BadLink) {
            failures += e.why
        }
    }
    return Found(servers, failures)
}

/** One outbound, a whole config, or a list of either. */
private fun fromJson(text: String): Found {
    val root = try {
        AppJson.parseToJsonElement(text)
    } catch (e: SerializationException) {
        return Found(emptyList(), listOf(Text("Not valid JSON", "Không phải JSON hợp lệ")))
    }
    val outbounds = outboundsIn(root)
    val servers = outbounds.filter { it.text("protocol")?.lowercase() == "vless" }.map { outbound ->
        val tidied = tidy(outbound)
        val name = outbound.text("remarks") ?: outbound.text("tag") ?: tidied.outbound.text("settings.address")
        Imported(name.orEmpty(), tidied.outbound, emptyMap(), tidied.notes)
    }
    if (servers.isNotEmpty()) return Found(servers, emptyList())
    return Found(emptyList(), listOf(Text("No VLESS server in this JSON", "JSON này không có máy chủ VLESS nào")))
}

private fun outboundsIn(value: JsonElement): List<JsonObject> = when (value) {
    is JsonArray -> value.flatMap(::outboundsIn)
    is JsonObject -> {
        val list = value.at("outbounds") as? JsonArray
        if (list == null) {
            if ("protocol" in value) listOf(value) else emptyList()
        } else {
            val name = value["remarks"]
            list.filterIsInstance<JsonObject>().map { if (name == null) it else JsonObject(it + ("remarks" to name)) }
        }
    }
    else -> emptyList()
}

internal fun decodeBase64(text: String): String? {
    val compact = text.filterNot(Char::isWhitespace).trimEnd('=').replace('-', '+').replace('_', '/')
    return try {
        Base64.getDecoder().decode(compact).decodeToString()
    } catch (e: IllegalArgumentException) {
        null
    }
}
