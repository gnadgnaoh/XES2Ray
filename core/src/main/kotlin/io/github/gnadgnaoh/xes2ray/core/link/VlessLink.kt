package io.github.gnadgnaoh.xes2ray.core.link

import io.github.gnadgnaoh.xes2ray.core.AppJson
import io.github.gnadgnaoh.xes2ray.core.EmptyObject
import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.schema.Checks
import io.github.gnadgnaoh.xes2ray.core.schema.strings
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonObject

/** A link that cannot be read. */
class BadLink(val why: Text) : Exception(why.en)

/** What a link or a config file gave. */
class Imported(val name: String, val outbound: JsonObject, val extras: Map<String, String>, val notes: List<Text>)

/** `vless://` links as described in XTLS/Xray-core discussion 716, with the parameters v2rayN and v2rayNG add. */
object VlessLink {
    const val SCHEME = "vless://"

    fun read(link: String): Imported {
        val body = link.trim().removePrefix(SCHEME)
        val name = decode(body.substringAfter('#', ""))
        val address = body.substringBefore('#').substringBefore('?').trimEnd('/')
        val query = parameters(body.substringBefore('#').substringAfter('?', ""))
        val used = mutableSetOf("type", "security")
        fun of(key: String): String? = query[key]?.takeIf(String::isNotBlank)?.also { used += key }

        val at = address.lastIndexOf('@')
        if (at < 1) throw BadLink(Text("The link has no user ID", "Link thiếu UUID"))
        val (host, port) = hostAndPort(address.substring(at + 1))

        val type = query["type"]?.lowercase()?.ifEmpty { null } ?: "tcp"
        if (type in removed) {
            throw BadLink(Text("Xray no longer has the \"$type\" transport", "Xray đã bỏ kiểu truyền tải \"$type\""))
        }
        val webHost = of("host")
        val path = of("path")
        val masks = of("fm")?.let { jsonObject(it, "fm") }

        val transport: Pair<String, Any?> = when (type) {
            "tcp", "raw" -> "rawSettings" to if (of("headerType") == "http") {
                json(
                    "header" to json(
                        "type" to "http",
                        "request" to json(
                            "path" to path?.split(','),
                            "headers" to webHost?.let { json("Host" to it.split(',')) },
                        ),
                    ),
                )
            } else {
                null
            }
            "ws", "websocket" -> "wsSettings" to json("host" to webHost, "path" to path)
            "httpupgrade" -> "httpupgradeSettings" to json("host" to webHost, "path" to path)
            "grpc" -> "grpcSettings" to json(
                "serviceName" to (of("serviceName") ?: path),
                "authority" to (of("authority") ?: webHost),
                "multiMode" to (of("mode") == "multi").takeIf { it },
            )
            "xhttp", "splithttp" -> "xhttpSettings" to json(
                "host" to webHost, "path" to path, "mode" to of("mode"), "extra" to of("extra")?.let { jsonObject(it, "extra") },
            )
            "kcp", "mkcp" -> "kcpSettings" to json("mtu" to of("mtu")?.toIntOrNull(), "tti" to of("tti")?.toIntOrNull())
            "hysteria" -> "hysteriaSettings" to json("auth" to of("auth"))
            else -> throw BadLink(Text("Unknown transport \"$type\"", "Không rõ kiểu truyền tải \"$type\""))
        }

        val security = query["security"]?.lowercase()
        // Links often leave the SNI out and mean the web host, which v2rayNG falls back to as well.
        val sni = of("sni") ?: of("peer") ?: webHost?.takeIf { type != "tcp" && type != "raw" }
        val secured: Pair<String, Any?>? = when (security) {
            null, "", "none" -> null
            "tls" -> "tlsSettings" to json(
                "serverName" to sni,
                "fingerprint" to of("fp"),
                "alpn" to of("alpn")?.split(',')?.map(String::trim),
                "echConfigList" to of("ech"),
                "pinnedPeerCertSha256" to of("pcs"),
                "verifyPeerCertByName" to of("vcn"),
                "allowInsecure" to insecureKeys.any { of(it) in setOf("1", "true") }.takeIf { it },
            )
            "reality" -> "realitySettings" to json(
                "serverName" to sni,
                "fingerprint" to of("fp"),
                "publicKey" to of("pbk")?.let(Checks.base64Url),
                "shortId" to of("sid"),
                "spiderX" to of("spx"),
                "mldsa65Verify" to of("pqv")?.let(Checks.base64Url),
            )
            else -> throw BadLink(Text("Xray no longer has \"$security\" security", "Xray không còn kiểu bảo mật \"$security\""))
        }

        val outbound = json(
            "protocol" to "vless",
            "settings" to json(
                "address" to host, "port" to port, "id" to decode(address.substring(0, at)),
                "flow" to of("flow"), "encryption" to of("encryption"),
            ),
            "streamSettings" to json(
                "network" to type,
                "security" to security,
                transport,
                secured ?: ("" to null),
                "finalmask" to when {
                    masks != null -> masks
                    type.endsWith("kcp") -> oldKcpMasks(of("headerType"), of("seed"), webHost)
                    secured != null -> of("spoof")?.let { fakeName(it, of("spoofMethod"), of("spoofCount"), of("spoofTTL"), query["alpn"]?.trim() == "h3") }
                    else -> null
                },
            ),
        )
        val tidied = tidy(outbound)
        return Imported(name.ifBlank { host }, tidied.outbound, query.filterKeys { it !in used }, tidied.notes)
    }

    /** The link for a server. What it cannot carry is in [lostBy]. */
    fun write(name: String, outbound: JsonObject, extras: Map<String, String> = emptyMap()): String {
        val settings = outbound.obj("settings") ?: EmptyObject
        val stream = inUse(outbound).obj("streamSettings") ?: EmptyObject
        val network = stream.text("network") ?: "tcp"
        val security = stream.text("security") ?: "none"
        val query = linkedMapOf<String, String?>("type" to network, "encryption" to (settings.text("encryption") ?: "none"), "security" to security)

        when (network) {
            "tcp" -> if (stream.text("rawSettings.header.type") == "http") {
                query["headerType"] = "http"
                query["path"] = stream.at("rawSettings.header.request.path")?.let { strings(it).joinToString(",") }
                query["host"] = stream.at("rawSettings.header.request.headers.Host")?.let { strings(it).joinToString(",") }
            }
            "ws", "httpupgrade" -> {
                query["path"] = stream.text("${network}Settings.path")
                query["host"] = stream.text("${network}Settings.host")
            }
            "grpc" -> {
                query["serviceName"] = stream.text("grpcSettings.serviceName")
                query["authority"] = stream.text("grpcSettings.authority")
                query["mode"] = if (stream.text("grpcSettings.multiMode") == "true") "multi" else "gun"
            }
            "xhttp" -> {
                val xhttp = stream.obj("xhttpSettings") ?: EmptyObject
                for (key in listOf("path", "host", "mode")) query[key] = xhttp.text(key)
                query["extra"] = JsonObject(xhttp - setOf("path", "host", "mode")).takeIf { it.isNotEmpty() }?.toString()
            }
            "kcp" -> {
                query["mtu"] = stream.text("kcpSettings.mtu")
                query["tti"] = stream.text("kcpSettings.tti")
            }
            "hysteria" -> query["auth"] = stream.text("hysteriaSettings.auth")
        }
        when (security) {
            "tls" -> {
                query["sni"] = stream.text("tlsSettings.serverName")
                query["fp"] = stream.text("tlsSettings.fingerprint")
                query["alpn"] = stream.at("tlsSettings.alpn")?.let { strings(it).joinToString(",") }
                query["ech"] = stream.text("tlsSettings.echConfigList")
                query["pcs"] = stream.text("tlsSettings.pinnedPeerCertSha256")
                query["vcn"] = stream.text("tlsSettings.verifyPeerCertByName")
            }
            "reality" -> {
                query["sni"] = stream.text("realitySettings.serverName")
                query["fp"] = stream.text("realitySettings.fingerprint")
                query["pbk"] = stream.text("realitySettings.publicKey")
                query["sid"] = stream.text("realitySettings.shortId")
                query["spx"] = stream.text("realitySettings.spiderX")
                query["pqv"] = stream.text("realitySettings.mldsa65Verify")
            }
        }
        query["flow"] = settings.text("flow")
        query["fm"] = stream.obj("finalmask")?.toString()
        query += extras.filterKeys { it !in query }

        val host = settings.text("address").orEmpty().let { if (':' in it) "[$it]" else it }
        val parameters = query.entries.filter { !it.value.isNullOrEmpty() }.joinToString("&") { "${it.key}=${encode(it.value!!)}" }
        return "$SCHEME${encode(settings.text("id").orEmpty())}@$host:${settings.text("port")}?$parameters#${encode(name)}"
    }

    /** Paths of the settings that are gone after sending [outbound] as a link. */
    fun lostBy(outbound: JsonObject): List<String> = missing(inUse(outbound), read(write("", outbound)).outbound, "")

    private fun missing(before: JsonObject, after: JsonObject, base: String): List<String> = before.flatMap { (key, value) ->
        val left = after[key]
        when {
            value is JsonObject && left is JsonObject -> missing(value, left, "$base$key.")
            value != left -> listOf(base + key)
            else -> emptyList()
        }
    }

    /** Header and seed of mKCP moved to `finalmask` in Xray 26. */
    private fun oldKcpMasks(header: String?, seed: String?, host: String?): JsonObject {
        val kind = header?.takeIf { it != "none" }?.let { if (it == "wechat-video") "wechat" else it }
        val masks = listOfNotNull(
            json("type" to "mkcp-legacy", "settings" to seed?.let { json("value" to it) }),
            kind?.let { json("type" to "mkcp-legacy", "settings" to json("header" to it, "value" to host.takeIf { kind == "dns" })) },
        )
        return json("udp" to masks)
    }

    /** The fake SNI of other apps. Over QUIC there are fewer ways for it. */
    private fun fakeName(name: String, method: String?, count: String?, ttl: String?, isQuic: Boolean): JsonObject {
        val way = when (method) {
            "decoy222", "low-ttl" -> "ttl"
            "wrong-checksum" -> "checksum"
            "wrong-sequence" -> "sequence".takeIf { !isQuic }
            "wrong-timestamp" -> "timestamp".takeIf { !isQuic }
            "wrong-md5" -> "md5".takeIf { !isQuic }
            "wrong-ack" -> "ack".takeIf { !isQuic }
            else -> null
        }
        val hops = ttl?.toIntOrNull()?.takeIf { way == "ttl" && it in 1..255 }
        if (isQuic) {
            val more = count?.toIntOrNull()?.takeIf { it in 2..16 }
            val settings = json("sni" to name, "way" to way, "ttl" to hops, "count" to more)
            return json("udp" to listOf(json("type" to "fakequic", "settings" to settings)))
        }
        return json("tcp" to listOf(json("type" to "fakehello", "settings" to json("sni" to name, "way" to way, "ttl" to hops))))
    }

    private fun hostAndPort(text: String): Pair<String, Int> {
        val host = if (text.startsWith("[")) text.substring(1).substringBefore(']') else text.substringBeforeLast(':', text)
        val port = text.substringAfter(']', text).substringAfterLast(':', "443").toIntOrNull()
        if (host.isEmpty()) throw BadLink(Text("The link has no address", "Link thiếu địa chỉ máy chủ"))
        if (port == null || port !in 1..65535) throw BadLink(Text("The port is wrong", "Cổng không đúng"))
        return decode(host) to port
    }

    private fun parameters(query: String): Map<String, String> =
        query.split('&').filter { '=' in it }.associate { it.substringBefore('=') to decode(it.substringAfter('=')) }

    private fun jsonObject(text: String, name: String): JsonObject = try {
        AppJson.parseToJsonElement(text) as? JsonObject
    } catch (e: SerializationException) {
        null
    } ?: throw BadLink(Text("\"$name\" is not valid JSON", "\"$name\" không phải JSON hợp lệ"))

    private val removed = setOf("http", "h2", "h3", "quic")
    private val insecureKeys = listOf("allowInsecure", "insecure", "allow_insecure")
}
