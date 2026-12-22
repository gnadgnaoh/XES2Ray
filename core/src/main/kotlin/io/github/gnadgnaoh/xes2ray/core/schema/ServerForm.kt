package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.link.inUse
import io.github.gnadgnaoh.xes2ray.core.obj
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonObject

private const val DOWNLOAD = "streamSettings.xhttpSettings.downloadSettings"

private val address = t("Address", "Địa chỉ máy chủ")
private val port = t("Port", "Cổng")

private val vlessFields = fields {
    add(
        "address", address, Kind.Line(Checks.host),
        t(
            "Domain or IP the phone connects to. With a CDN this can be a clean IP instead of the server itself.",
            "Tên miền hoặc IP mà điện thoại kết nối tới. Khi dùng CDN, đây có thể là IP sạch thay vì chính máy chủ.",
        ),
        basic = true, required = true,
    )
    add("port", port, Kind.Whole(1L..65535), basic = true, required = true)
    add("id", t("User ID (UUID)", "UUID người dùng"), Kind.Line(Checks.userId, secret = true), basic = true, required = true)
    add(
        "flow", t("Flow", "Flow"),
        Kind.Choice(
            listOf(
                Option(null, t("None", "Không")),
                named("xtls-rprx-vision", "Vision", "Vision"),
                named("xtls-rprx-vision-udp443", "Vision, QUIC allowed", "Vision, cho qua QUIC"),
            ),
        ),
        t(
            "Vision passes the TLS traffic of apps through without encrypting it twice, which saves CPU and battery. The server must allow it for this user.",
            "Vision chuyển thẳng lưu lượng TLS của app mà không mã hóa hai lần, đỡ CPU và pin. Máy chủ phải bật cho người dùng này.",
        ),
        basic = true,
    )
    add(
        "encryption", t("VLESS encryption", "Mã hóa VLESS (encryption)"), Kind.Line(Checks.encryption),
        t("The client string printed by xray vlessenc on the server.", "Chuỗi dành cho client do lệnh xray vlessenc in ra trên máy chủ."), "none",
    )
}

private val muxFields = fields {
    add(
        "maxInnerConns", t("TCP connections sharing one", "Số kết nối TCP đi chung một"), Kind.Whole(0L..32767),
        t(
            "Saves handshakes when an app opens many connections. XHTTP already shares connections, so leave it empty there. It does not work with Vision.",
            "Đỡ phải bắt tay nhiều lần khi app mở nhiều kết nối. XHTTP đã tự gộp nên hãy để trống. Không dùng được với Vision.",
        ),
        "0", basic = true,
    )
    add(
        "xudpMaxInnerConns", t("UDP flows sharing one", "Số luồng UDP đi chung một"), Kind.Whole(0L..32767),
        t("With 0, UDP goes along with TCP if that is shared.", "Để 0 thì UDP đi cùng TCP nếu TCP có gộp."), "0",
    )
    inside("", { sharesConnections(it.scope) }) {
        add(
            "xudpProxyUDP443", t("QUIC (UDP 443)", "QUIC (UDP 443)"),
            Kind.Choice(
                listOf(
                    Option(null, t("Reject, so apps use TCP", "Từ chối, để app chuyển sang TCP")),
                    named("allow", "Share a connection", "Đi chung kết nối"), named("skip", "Use its own connection", "Đi kết nối riêng"),
                ),
            ),
        )
        add("maxReuseTimes", t("TCP connections until a new one", "Số kết nối TCP trước khi thay mới"), Kind.Whole(0L..65535), hint = "1024")
        add("xudpMaxReuseTimes", t("UDP flows until a new one", "Số luồng UDP trước khi thay mới"), Kind.Whole(0L..65535), hint = "1024")
    }
}

/** Whether [multiplex] makes connections share one. */
internal fun sharesConnections(multiplex: JsonObject) = multiplex.isSet("maxInnerConns") || multiplex.isSet("xudpMaxInnerConns")

private val otherFields = fields {
    add(
        "targetStrategy", t("Resolving the visited domains", "Cách phân giải tên miền truy cập"), domainStrategy(),
        t("AsIs sends the domain to the server, which is best for most cases.", "AsIs là gửi nguyên tên miền cho máy chủ, tốt nhất cho đa số trường hợp."),
    )
    add(
        "sendThrough", t("Send from address", "Gửi từ địa chỉ"), Kind.Line(Checks.sendThrough),
        t("A local address of this phone.", "Một địa chỉ của chính điện thoại này."),
    )
    add(
        "settings.testpre", t("Connections opened in advance", "Số kết nối mở sẵn"), Kind.Whole(0L..32),
        t(
            "Saves the handshake time, but keeps the radio and the server busy. It must stay off to save battery.",
            "Bớt thời gian bắt tay, nhưng giữ sóng và máy chủ luôn bận. Muốn tiết kiệm pin thì phải để tắt.",
        ),
        "0",
    )
    add(
        "settings.testseed", t("Vision padding", "Đệm của Vision (testseed)"), Kind.Numbers(4, 1..INT), hint = "900, 500, 900, 256",
        shown = { it.outbound.text("settings.flow") != null },
    )
    add("settings.level", t("Policy level", "Mức chính sách (level)"), Kind.Whole(0..INT), hint = "0")
}

private val downloadFields = fields {
    add(
        "address", address, Kind.Line(Checks.host),
        t("Empty means the same address as the server.", "Để trống thì dùng chung địa chỉ máy chủ."), basic = true,
    )
    add("port", port, Kind.Whole(1L..65535), basic = true, required = true)
}

/** The XHTTP options that Xray reads for the download side. The rest is about uploads. */
private val downloadTransport = setOf(
    "host", "path", "headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingPlacement", "xPaddingKey", "xPaddingHeader", "xPaddingMethod",
    "sessionIDPlacement", "sessionIDKey", "xmux", "h2Params",
)

private val vlessSections = listOf(
    Section("server", t("Server", "Máy chủ"), "settings", vlessFields),
    Section("transport", t("Transport", "Truyền tải"), "streamSettings", transportFields),
    Section("security", t("Security", "Bảo mật"), "streamSettings", securityFields),
    Section("mux", t("Shared connections (Mux)", "Gộp kết nối (Mux)"), "settings.multiplex", muxFields),
    Section("download", t("Download route", "Đường tải xuống"), DOWNLOAD, downloadFields, ::hasDownload),
    Section(
        "download.transport", t("Download route: XHTTP", "Đường tải xuống: XHTTP"), DOWNLOAD,
        transportFields.filter { it.path.removePrefix("xhttpSettings.").substringBefore('.') in downloadTransport },
        ::hasDownload,
    ),
    Section("download.security", t("Download route: security", "Đường tải xuống: bảo mật"), DOWNLOAD, securityFields, ::hasDownload),
    Section("download.socket", t("Download route: connection", "Đường tải xuống: kết nối"), "$DOWNLOAD.sockopt", socketFields, ::hasDownload),
    Section("mask", t("Disguise and QUIC", "Ngụy trang và QUIC"), "streamSettings.finalmask", maskFields),
    Section("socket", t("Connection", "Kết nối"), "streamSettings.sockopt", socketFields),
    Section("other", t("Other", "Khác"), "", otherFields),
)

private fun hasDownload(outbound: JsonObject) = inUse(outbound).obj(DOWNLOAD) != null

/** Every section of the editor for a server, whatever is visible right now. */
fun sectionsOf(outbound: JsonObject): List<Section> = when (outbound.text("protocol")) {
    "vless" -> vlessSections
    else -> emptyList()
}
