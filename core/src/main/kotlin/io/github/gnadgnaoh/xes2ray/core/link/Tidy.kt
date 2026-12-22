package io.github.gnadgnaoh.xes2ray.core.link

import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.clearing
import io.github.gnadgnaoh.xes2ray.core.flag
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.setting
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** An outbound in the one form the rest of the app expects, and what had to be left out. */
class Tidied(val outbound: JsonObject, val notes: List<Text>)

/**
 * Brings the many spellings Xray accepts down to one: flat `settings` instead of `vnext`, current
 * transport names, XHTTP options without the `extra` wrapper, and no keys that only repeat a default.
 */
fun tidy(outbound: JsonObject): Tidied {
    val notes = mutableListOf<Text>()
    var out = outbound.clearing("tag").clearing("remarks")
    out = out.setting("protocol", out.text("protocol").orEmpty().lowercase())
    out = out.setting("settings", flat(out.obj("settings") ?: EmptyObject))
    out.obj("streamSettings")?.let { out = out.setting("streamSettings", stream(it, notes)) }
    if (out.text("settings.encryption") == "none") out = out.clearing("settings.encryption")
    if (out.text("settings.flow") == "") out = out.clearing("settings.flow")
    out.obj("mux")?.let { mux ->
        if (mux.flag("enabled") && out.obj("settings.multiplex") == null) out = out.setting("settings.multiplex", multiplex(mux))
    }
    return Tidied(pruned(out.clearing("mux")), notes)
}

/** The former `mux` object in the words of today. There, 0 was 8 connections and less than 0 was off. */
private fun multiplex(mux: JsonObject): JsonObject {
    fun count(name: String, usual: Int) = when (val count = mux.text(name)?.toIntOrNull() ?: 0) {
        0 -> usual
        else -> count.coerceAtLeast(0)
    }
    return json(
        "maxInnerConns" to count("concurrency", 8).takeIf { it > 0 },
        "xudpMaxInnerConns" to count("xudpConcurrency", 0).takeIf { it > 0 },
        "xudpProxyUDP443" to mux.text("xudpProxyUDP443").takeIf { it != "reject" },
    )
}

/**
 * [outbound] without the settings of transports and security types that are not selected. The editor
 * keeps those, so that switching back and forth loses nothing.
 */
fun inUse(outbound: JsonObject): JsonObject {
    val stream = outbound.obj("streamSettings") ?: return outbound
    return outbound.setting("streamSettings", streamInUse(stream))
}

private fun streamInUse(stream: JsonObject): JsonObject {
    val used = setOf("${stream.text("network") ?: "raw"}Settings", "${stream.text("security") ?: "none"}Settings")
    val out = JsonObject(stream.filterKeys { !it.endsWith("Settings") || it in used })
    val download = out.obj("xhttpSettings.downloadSettings") ?: return out
    if (out.text("xhttpSettings.mode") == "stream-one") return out.clearing("xhttpSettings.downloadSettings")
    return out.setting("xhttpSettings.downloadSettings", streamInUse(download))
}

/** `vnext: [{address, port, users: [{…}]}]` written flat. */
private fun flat(settings: JsonObject): JsonObject {
    val server = (settings["vnext"] as? JsonArray)?.firstOrNull() as? JsonObject ?: return settings
    val user = (server["users"] as? JsonArray)?.firstOrNull() as? JsonObject ?: EmptyObject
    return JsonObject(settings - "vnext" + (server - "users") + user)
}

private fun stream(settings: JsonObject, notes: MutableList<Text>): JsonObject {
    var out = settings
    out.text("method")?.let { out = out.clearing("method").setting("network", it) }
    out = when (val network = out.text("network")?.lowercase()) {
        null, "raw", "tcp" -> out.clearing("network")
        else -> out.setting("network", networkNames[network] ?: network)
    }
    out = out.renamed("tcpSettings", "rawSettings").renamed("splithttpSettings", "xhttpSettings")

    val security = out.text("security")?.lowercase()
    out = if (security == null || security == "none" || security == "") out.clearing("security") else out.setting("security", security)
    if (out.flag("tlsSettings.allowInsecure")) notes += insecure
    out = out.clearing("tlsSettings.allowInsecure")
    out.text("realitySettings.password")?.let {
        out = out.clearing("realitySettings.password").setting("realitySettings.publicKey", it)
    }

    if (out.text("rawSettings.header.type") == "none") out = out.clearing("rawSettings.header")
    out.obj("xhttpSettings")?.let { out = out.setting("xhttpSettings", xhttp(it, notes)) }
    out.obj("wsSettings.headers")?.let { headers ->
        val name = headers.keys.find { it.equals("host", ignoreCase = true) } ?: return@let
        if (out.text("wsSettings.host").isNullOrEmpty()) out = out.setting("wsSettings.host", headers.text(name).orEmpty())
        out = out.setting("wsSettings.headers", JsonObject(headers - name))
    }

    out.obj("sockopt")?.let { sockopt ->
        if (sockopt.text("dialerProxy") != null) notes += chained
        out = out.setting("sockopt", sockopt.clearing("dialerProxy").renamed("tcpcongestion", "tcpCongestion"))
    }
    return out
}

/** Xray takes everything except host, path and mode from `extra` once that is present. */
private fun xhttp(settings: JsonObject, notes: MutableList<Text>): JsonObject {
    val extra = settings.obj("extra")
    var out = if (extra == null) settings else JsonObject(extra - outer - "extra" + settings.filterKeys { it in outer })
    if (out.text("mode") == "auto") out = out.clearing("mode")
    out.obj("downloadSettings")?.let { out = out.setting("downloadSettings", stream(it, notes).setting("network", "xhttp")) }
    return out
}

private fun JsonObject.renamed(from: String, to: String): JsonObject {
    val value = this[from] ?: return this
    return JsonObject(this - from + (to to (this[to] ?: value)))
}

/** Without nulls, empty strings and empty objects. */
private fun pruned(value: JsonObject): JsonObject = JsonObject(
    buildMap {
        for ((key, item) in value) {
            when (item) {
                is JsonNull -> Unit
                is JsonObject -> pruned(item).let { if (it.isNotEmpty() || key == "settings") put(key, it) }
                is JsonPrimitive -> if (!item.isString || item.content.isNotEmpty()) put(key, item)
                is JsonArray -> if (item.isNotEmpty()) put(key, item)
            }
        }
    },
)

private val outer = setOf("host", "path", "mode")

private val networkNames = mapOf("splithttp" to "xhttp", "websocket" to "ws", "mkcp" to "kcp")

private val insecure = Text(
    "It allowed any certificate, which Xray no longer does. If connecting fails, fill in the certificate SHA-256.",
    "Cấu hình này cho phép mọi chứng chỉ, nhưng Xray đã bỏ tính năng đó. Nếu không kết nối được, hãy điền SHA-256 của chứng chỉ.",
)

private val chained = Text(
    "It went through another outbound (dialerProxy). Choose the server to go through again.",
    "Cấu hình này đi qua một outbound khác (dialerProxy). Hãy chọn lại máy chủ trung gian.",
)
