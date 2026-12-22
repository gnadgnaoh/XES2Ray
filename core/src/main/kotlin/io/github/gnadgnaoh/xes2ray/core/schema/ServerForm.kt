package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.flag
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
        "enabled", t("Mux", "Gộp kết nối (Mux)"), Kind.Switch(),
        t(
            "Carries several connections in one. XHTTP already does this by itself, so leave it off there.",
            "Chở nhiều kết nối trong một. XHTTP đã tự làm việc này nên hãy để tắt.",
        ),
        basic = true,
    )
    inside("", { it.scope.flag("enabled") }) {
        add(
            "concurrency", t("TCP connections per tunnel", "Số kết nối TCP mỗi đường hầm"), Kind.Whole(-1L..1024),
            t("-1 keeps TCP out of Mux. Xray raises smaller values to 128.", "-1 là không gộp TCP. Xray nâng các giá trị nhỏ hơn lên 128."), "128",
        )
        add(
            "xudpConcurrency", t("UDP flows per tunnel", "Số luồng UDP mỗi đường hầm"), Kind.Whole(-1L..1024),
            t("0 shares the tunnels of TCP, -1 keeps UDP out of Mux.", "0 là đi chung đường hầm với TCP, -1 là không gộp UDP."), "0",
        )
        add(
            "xudpProxyUDP443", t("QUIC (UDP 443) in Mux", "QUIC (UDP 443) trong Mux"),
            Kind.Choice(
                listOf(
                    Option(null, t("Reject, so apps use TCP", "Từ chối, để app chuyển sang TCP")),
                    named("allow", "Allow", "Cho phép"), named("skip", "Send outside Mux", "Gửi ngoài Mux"),
                ),
            ),
        )
    }
}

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
    "sessionIDPlacement", "sessionIDKey", "xmux",
)

private val vlessSections = listOf(
    Section("server", t("Server", "Máy chủ"), "settings", vlessFields),
    Section("transport", t("Transport", "Truyền tải"), "streamSettings", transportFields),
    Section("security", t("Security", "Bảo mật"), "streamSettings", securityFields),
    Section("mux", t("Mux", "Mux"), "mux", muxFields),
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
