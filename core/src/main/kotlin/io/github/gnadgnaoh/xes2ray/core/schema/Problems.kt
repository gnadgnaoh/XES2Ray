package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.link.inUse
import io.github.gnadgnaoh.xes2ray.core.model.Core
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.text
import kotlin.math.pow
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** Something the cores would refuse, or that would not work. [path] starts at the outbound. */
data class Problem(
    val section: String,
    val path: String,
    val what: Text,
    /** Whether it can work, but should not. */
    val isWarning: Boolean = false,
)

/** Everything wrong with a server for this [core]. An empty list does not replace its `run -test`, it only comes first. */
fun problemsOf(outbound: JsonObject, core: Core = Core.Xray): List<Problem> = buildList {
    for (section in sectionsOf(outbound)) {
        if (!section.shown(outbound)) continue
        val here = section.here(outbound)
        val base = if (section.scope.isEmpty()) "" else section.scope + "."
        for (field in section.fields) {
            if (field.shown(here)) problemOf(field, here)?.let { add(Problem(section.id, base + field.path, it)) }
        }
    }
    addAll(conflicts(outbound, core))
}

private fun problemOf(field: Field, here: Here): Text? {
    val value = here.scope.at(field.path).takeUnless { it is JsonArray && it.isEmpty() }
        ?: return if (field.required) t("${field.name.en} is missing", "Thiếu ${field.name.vi}") else null
    return problemOf(field.kind, value, here.outbound)?.let { t("${field.name.en}: ${it.en}", "${field.name.vi}: ${it.vi}") }
}

private fun problemOf(kind: Kind, value: JsonElement, outbound: JsonObject): Text? = when (kind) {
    is Kind.Records -> (value as? JsonArray).orEmpty().firstNotNullOfOrNull { problemIn(kind.fields, it, outbound) }
    is Kind.Layers -> (value as? JsonArray).orEmpty().firstNotNullOfOrNull { item ->
        val layer = kind.types.find { it.type == (item as? JsonObject)?.text("type") }
        if (layer == null) {
            t("unknown type", "loại không rõ")
        } else {
            problemIn(layer.fields, (item as JsonObject)["settings"] ?: JsonObject(emptyMap()), outbound)
        }
    }
    is Kind.Part, is Kind.Raw -> null
    else -> when (val parsed = kind.read(kind.show(value))) {
        is Parsed.Ok -> null
        is Parsed.Bad -> parsed.why
    }
}

private fun problemIn(fields: List<Field>, value: JsonElement, outbound: JsonObject): Text? {
    val here = Here(outbound, value as? JsonObject ?: return t("not an object", "không phải một mục"))
    return fields.filter { it.shown(here) }.firstNotNullOfOrNull { problemOf(it, here) }
}

/** Rules between fields, as Xray checks them when it loads a config. */
private fun conflicts(outbound: JsonObject, core: Core): List<Problem> = buildList {
    val stream = inUse(outbound).obj("streamSettings") ?: JsonObject(emptyMap())
    val network = stream.text("network") ?: "raw"
    val security = stream.text("security") ?: "none"
    val encrypted = (outbound.text("settings.encryption") ?: "none") != "none"
    val flow = outbound.text("settings.flow")
    val multiplex = outbound.obj("settings.multiplex") ?: JsonObject(emptyMap())
    fun bad(section: String, path: String, en: String, vi: String) = add(Problem(section, path, t(en, vi)))

    if (security == "none" && !encrypted && !isPrivate(outbound.text("settings.address").orEmpty())) {
        if (core == Core.Xray) {
            bad(
                "security", "streamSettings.security",
                "Xray refuses VLESS without TLS, REALITY or VLESS encryption, except on a local network",
                "Xray không cho dùng VLESS mà không có TLS, REALITY hoặc mã hóa VLESS, trừ khi trong mạng nội bộ",
            )
        } else {
            val what = t(
                "Without TLS or REALITY everyone on the way can see which sites you visit, and use your server",
                "Không có TLS hoặc REALITY thì ai ở giữa đường truyền cũng thấy bạn vào trang nào và dùng được máy chủ của bạn",
            )
            add(Problem("security", "streamSettings.security", what, isWarning = true))
        }
    }
    if (security == "reality" && network !in setOf("raw", "xhttp", "grpc")) {
        bad("security", "streamSettings.security", "REALITY works with RAW, XHTTP and gRPC only", "REALITY chỉ dùng được với RAW, XHTTP và gRPC")
    }
    if (flow != null && !encrypted && (network != "raw" || security == "none")) {
        bad(
            "server", "settings.flow", "Vision needs RAW with TLS or REALITY, or VLESS encryption",
            "Vision cần RAW kèm TLS hoặc REALITY, hoặc mã hóa VLESS",
        )
    }
    if (flow != null && multiplex.isSet("maxInnerConns")) {
        bad("mux", "settings.multiplex.maxInnerConns", "With Vision only UDP can share connections", "Dùng Vision thì chỉ gộp được UDP")
    }
    if (network == "hysteria" && security != "tls") {
        bad("security", "streamSettings.security", "Hysteria needs TLS", "Hysteria cần TLS")
    }
    if (network == "xhttp") {
        val xhttp = stream.obj("xhttpSettings") ?: JsonObject(emptyMap())
        val mode = xhttp.text("mode") ?: "auto"
        if (mode != "packet-up" && xhttp.text("uplinkDataPlacement") in setOf("header", "cookie")) {
            bad(
                "transport", "streamSettings.xhttpSettings.uplinkDataPlacement",
                "Upload data in headers or cookies needs packet-up mode", "Đặt dữ liệu tải lên ở header hoặc cookie thì phải chọn packet-up",
            )
        }
        if (mode != "packet-up" && xhttp.text("uplinkHTTPMethod")?.uppercase() == "GET") {
            bad("transport", "streamSettings.xhttpSettings.uplinkHTTPMethod", "Uploading with GET needs packet-up mode", "Tải lên bằng GET thì phải chọn packet-up")
        }
        shortestSessionId(xhttp)?.let {
            bad(
                "transport", "streamSettings.xhttpSettings.sessionIDLength",
                "With these characters a session ID needs a length of $it or more", "Với bộ ký tự này, mã phiên phải dài từ $it trở lên",
            )
        }
    }
    if (network == "kcp") {
        val mtu = stream.text("kcpSettings.mtu")?.toLongOrNull() ?: 1350
        if ((stream.text("kcpSettings.maxSendingWindow")?.toLongOrNull() ?: mtu) < mtu) {
            bad("transport", "streamSettings.kcpSettings.maxSendingWindow", "The sending window must hold one packet ($mtu)", "Cửa sổ gửi phải chứa được một gói ($mtu)")
        }
    }
    for (path in listOf("xhttpSettings", "xhttpSettings.downloadSettings.xhttpSettings", "xdriveSettings")) {
        val xmux = stream.obj("$path.xmux") ?: continue
        if (xmux.isSet("maxConnections") && xmux.isSet("maxConcurrency")) {
            bad(
                "transport", "streamSettings.$path.xmux.maxConcurrency",
                "Set either the number of connections or the streams per connection, not both",
                "Chỉ đặt số kết nối hoặc số luồng mỗi kết nối, không đặt cả hai",
            )
        }
    }
    if (network == "xdrive") {
        addAll(storageProblems(stream.obj("xdriveSettings") ?: JsonObject(emptyMap())))
        if (!encrypted) bad("server", "settings.encryption", "XDRIVE needs VLESS encryption", "XDRIVE cần mã hóa VLESS")
        if (flow != null) bad("server", "settings.flow", "XDRIVE does not support Vision", "XDRIVE không hỗ trợ Vision")
        if (outbound.isSet("settings.testpre")) bad("other", "settings.testpre", "XDRIVE cannot open connections in advance", "XDRIVE không mở sẵn kết nối được")
        if (sharesConnections(multiplex) && multiplex.text("xudpProxyUDP443") == "skip") {
            bad("mux", "settings.multiplex.xudpProxyUDP443", "XDRIVE has no other connection for QUIC", "XDRIVE không có kết nối riêng cho QUIC")
        }
    }
    val congestion = stream.text("finalmask.quicParams.congestion").orEmpty()
    if (congestion == "force-brutal" && !stream.isSet("finalmask.quicParams.brutalUp")) {
        bad("mask", "streamSettings.finalmask.quicParams.brutalUp", "force-brutal needs your upload speed", "force-brutal cần có tốc độ tải lên của bạn")
    }
    if (network == "xhttp" && congestion == "brutal") {
        bad(
            "mask", "streamSettings.finalmask.quicParams.congestion",
            "brutal is for Hysteria. With XHTTP choose force-brutal, bbr or reno", "brutal chỉ dành cho Hysteria. Với XHTTP hãy chọn force-brutal, bbr hoặc reno",
        )
    }
    if (network == "xdrive" && stream.at("tlsSettings.alpn")?.let(::strings) == listOf("h3")) {
        if (congestion.endsWith("brutal")) {
            bad("mask", "streamSettings.finalmask.quicParams.congestion", "XDRIVE over HTTP/3 needs bbr or reno", "XDRIVE qua HTTP/3 phải dùng bbr hoặc reno")
        }
        val masks = (stream.at("finalmask.udp") as? JsonArray).orEmpty().map { (it as? JsonObject)?.text("type") }
        if (stream.text("xdriveSettings.service") == "google-drive" && masks.any { it != "noise" }) {
            bad("mask", "streamSettings.finalmask.udp", "Google Drive over HTTP/3 only takes noise", "Google Drive qua HTTP/3 chỉ dùng được gói nhiễu (noise)")
        }
    }
    if (stream.at("sockopt.happyEyeballs.tryDelayMs") != null && stream.text("sockopt.domainStrategy") == null) {
        bad(
            "socket", "streamSettings.sockopt.domainStrategy", "Racing addresses needs a resolving choice other than AsIs",
            "Muốn đua nhiều địa chỉ thì cách phân giải phải khác AsIs",
        )
    }
}

/** The length that is missing for session IDs made of the chosen characters, which Xray wants to have 2^31 values. */
private fun shortestSessionId(xhttp: JsonObject): Int? {
    val table = xhttp.text("sessionIDTable") ?: return null
    val characters = sessionTables[table] ?: table.length
    val ends = xhttp.text("sessionIDLength")?.split('-')?.map { it.toIntOrNull() ?: 0 } ?: listOf(0)
    val values = (ends.first()..ends.last()).sumOf { characters.toDouble().pow(it) }
    if (ends.first() > 0 && values >= SESSION_IDS) return null
    return (1..32).find { characters.toDouble().pow(it) >= SESSION_IDS } ?: 32
}

private const val SESSION_IDS = 2147483648.0

private val sessionTables = mapOf(
    "Base62" to 62, "base36" to 36, "BASE36" to 36, "hex" to 16, "HEX" to 16, "alphabet" to 26, "Alphabet" to 52, "ALPHABET" to 26, "number" to 10,
)

/** What each storage service of XDRIVE has to be given. */
private fun storageProblems(xdrive: JsonObject): List<Problem> = buildList {
    val service = xdrive.text("service")
    val secrets = xdrive.at("secrets")?.let(::strings).orEmpty().size
    fun bad(path: String, en: String, vi: String) = add(Problem("transport", "streamSettings.xdriveSettings.$path", t(en, vi)))
    if (service != "template" && xdrive.text("remoteFolder") == null) bad("remoteFolder", "Folder is missing", "Thiếu Thư mục")
    if (service == "google-drive" && secrets != 3) {
        bad("secrets", "Google Drive needs client ID, client secret and refresh token", "Google Drive cần client ID, client secret và refresh token")
    }
    if (service == "s3" && secrets !in 2..3) {
        bad("secrets", "S3 needs access key ID, secret access key and maybe a session token", "S3 cần access key ID, secret access key và có thể thêm session token")
    }
    if (service == "s3" && xdrive.text("remoteFolder").orEmpty().removeSuffix("/").split('/').any { it in setOf("", ".", "..") }) {
        bad("remoteFolder", "Write the folder without / in front", "Ghi thư mục không có dấu / ở đầu")
    }
}

internal fun JsonObject.isSet(path: String) = text(path).let { it != null && it != "0" }

/** Whether Xray counts [address] as local and lets VLESS run there without encryption. */
private fun isPrivate(address: String): Boolean {
    if (Checks.isIpv4(address)) {
        val (a, b) = address.split('.').map(String::toInt)
        return a == 10 || a == 127 || (a == 172 && b in 16..31) || (a == 192 && b == 168) || (a == 169 && b == 254)
    }
    if (Checks.isIpv6(address)) {
        val first = address.substringBefore(':').ifEmpty { "0" }.toInt(16)
        return address == "::1" || first in 0xfc00..0xfdff || first in 0xfe80..0xfebf
    }
    val name = address.lowercase().trimEnd('.')
    return '.' !in name || privateSuffixes.any { name.endsWith(".$it") }
}

private val privateSuffixes = listOf("lan", "localdomain", "example", "invalid", "localhost", "test", "local", "home.arpa", "internal")
