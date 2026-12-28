package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.Text
import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.config.usesUdp
import io.github.gnadgnaoh.xes2ray.core.link.inUse
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.text
import kotlin.math.pow
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** Something the core would refuse, or that would not work. [path] starts at the outbound. */
data class Problem(
    val section: String,
    val path: String,
    val what: Text,
    /** Whether it can work, but should not. */
    val isWarning: Boolean = false,
)

/** Everything wrong with a server. An empty list does not replace `run -test` of the core, it only comes first. */
fun problemsOf(outbound: JsonObject): List<Problem> = buildList {
    for (section in sectionsOf(outbound)) {
        if (!section.shown(outbound)) continue
        val here = section.here(outbound)
        val base = if (section.scope.isEmpty()) "" else section.scope + "."
        for (field in section.fields) {
            if (field.shown(here)) problemOf(field, here)?.let { add(Problem(section.id, base + field.path, it)) }
        }
    }
    addAll(conflicts(outbound))
}

private fun problemOf(field: Field, here: Here): Text? {
    val value = here.scope.at(field.path).takeUnless { it is JsonArray && it.isEmpty() }
        ?: return if (field.required) t("${field.name.en} is missing", "Thiếu ${field.name.vi}") else null
    return problemOf(field.kind, value, here.outbound)?.let { t("${field.name.en}: ${it.en}", "${field.name.vi}: ${it.vi}") }
}

private fun problemOf(kind: Kind, value: JsonElement, outbound: JsonObject): Text? = when (kind) {
    is Kind.Records -> (value as? JsonArray).orEmpty().firstNotNullOfOrNull { problemIn(kind.fields, it, outbound) }
    is Kind.Layers -> (value as? JsonArray).orEmpty().firstNotNullOfOrNull { item ->
        val type = (item as? JsonObject)?.text("type")
        val layer = kind.types.find { it.type == type }
        if (layer == null) {
            t("this app does not know $type", "app không có loại $type")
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

/** Rules between fields, as the core checks them when it loads a config. */
private fun conflicts(outbound: JsonObject): List<Problem> = buildList {
    val stream = inUse(outbound).obj("streamSettings") ?: JsonObject(emptyMap())
    val network = stream.text("network") ?: "raw"
    val security = stream.text("security") ?: "none"
    val encrypted = (outbound.text("settings.encryption") ?: "none") != "none"
    val flow = outbound.text("settings.flow")
    val multiplex = outbound.obj("settings.multiplex") ?: JsonObject(emptyMap())
    fun bad(section: String, path: String, en: String, vi: String) = add(Problem(section, path, t(en, vi)))

    if (security == "none" && !encrypted && !isPrivate(outbound.text("settings.address").orEmpty())) {
        val what = t(
            "Without TLS or REALITY everyone on the way can see which sites you visit, and use your server",
            "Không có TLS hoặc REALITY thì ai ở giữa đường truyền cũng thấy bạn vào trang nào và dùng được máy chủ của bạn",
        )
        add(Problem("security", "streamSettings.security", what, isWarning = true))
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
    if (flow != null && !encrypted && network == "raw" && stream.text("rawSettings.header.type") == "http") {
        bad("server", "settings.flow", "Vision does not work together with the HTTP disguise", "Vision không dùng chung được với ngụy trang HTTP")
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
    for (path in listOf("xhttpSettings", "xhttpSettings.downloadSettings.xhttpSettings")) {
        val xmux = stream.obj("$path.xmux") ?: continue
        if (xmux.isSet("maxConnections") && xmux.isSet("maxConcurrency")) {
            bad(
                "transport", "streamSettings.$path.xmux.maxConcurrency",
                "Set either the number of connections or the streams per connection, not both",
                "Chỉ đặt số kết nối hoặc số luồng mỗi kết nối, không đặt cả hai",
            )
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
    val tcpLayers = (stream.at("finalmask.tcp") as? JsonArray).orEmpty().map { (it as? JsonObject)?.text("type") }
    if ("fakehello" in tcpLayers) {
        if (tcpLayers.size > 1) {
            bad("mask", "streamSettings.finalmask.tcp", "The fake SNI cannot be together with other layers", "Fake SNI không dùng chung với lớp khác")
        }
        if (security == "none" && network !in setOf("kcp", "hysteria")) {
            bad("mask", "streamSettings.finalmask.tcp", "The fake SNI needs TLS or REALITY", "Fake SNI cần có TLS hoặc REALITY")
        }
    }
    val udpLayers = (stream.at("finalmask.udp") as? JsonArray).orEmpty().map { (it as? JsonObject)?.text("type") }
    if ("fakequic" in udpLayers && udpLayers.dropWhile { it != "fakequic" }.drop(1).any { it != "udphop" }) {
        bad(
            "mask", "streamSettings.finalmask.udp", "Only port hopping can come after the fake SNI",
            "Sau Fake SNI chỉ có thể là Nhảy cổng, các lớp khác phải đứng trước",
        )
    }
    // Otherwise the real name would go out alone.
    val isUdp = usesUdp(outbound, "streamSettings")
    if (isUdp && "fakehello" in tcpLayers && "fakequic" !in udpLayers) {
        bad(
            "mask", "streamSettings.finalmask.tcp", "This connection runs over UDP, so it needs the fake SNI for QUIC",
            "Kết nối này chạy qua UDP nên phải dùng Fake SNI (QUIC) ở phần UDP",
        )
    }
    if (!isUdp && "fakequic" in udpLayers && "fakehello" !in tcpLayers) {
        bad(
            "mask", "streamSettings.finalmask.udp", "This connection runs over TCP, so it needs the fake SNI for TLS",
            "Kết nối này chạy qua TCP nên phải dùng Fake SNI (TLS) ở phần TCP",
        )
    }
    if (stream.at("sockopt.happyEyeballs.tryDelayMs") != null && stream.text("sockopt.domainStrategy") == null) {
        bad(
            "socket", "streamSettings.sockopt.domainStrategy", "Racing addresses needs a resolving choice other than AsIs",
            "Muốn đua nhiều địa chỉ thì cách phân giải phải khác AsIs",
        )
    }
}

/** The length that is missing for session IDs made of the chosen characters, which must have 2^31 values. */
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

internal fun JsonObject.isSet(path: String) = text(path).let { it != null && it != "0" }

/** Whether [address] is nearby, where nobody else is on the way. */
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
