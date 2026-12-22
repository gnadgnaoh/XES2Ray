package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.at
import kotlinx.serialization.json.JsonPrimitive

private val strategies = arrayOf(
    "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4", "ForceIP", "ForceIPv4", "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4",
)

internal fun domainStrategy() = choice("AsIs", *strategies)

/** `sockopt`: how the phone's kernel handles the connection to the server. */
internal val socketFields = fields {
    add(
        "domainStrategy", t("Resolving the server's domain", "Cách phân giải tên miền máy chủ"), domainStrategy(),
        t(
            "AsIs leaves it to the system. The others use the DNS of this app: 4 and 6 are the address families, Force never falls back.",
            "AsIs để hệ thống lo. Các lựa chọn khác dùng DNS của app: 4 và 6 là loại địa chỉ, Force là không lùi về cách khác.",
        ),
    )
    inside("happyEyeballs.") {
        add(
            "tryDelayMs", t("Race the addresses", "Thử đua nhiều địa chỉ"), Kind.Whole(0L..5000, "ms"),
            t(
                "Tries the next address after this delay and keeps the fastest. 250 is a good value. Needs a choice other than AsIs above.",
                "Sau khoảng chờ này thì thử địa chỉ kế tiếp và giữ cái nhanh nhất. 250 là hợp lý. Cần chọn cách phân giải khác AsIs ở trên.",
            ),
            "0",
        )
        inside("", { it.scope.at("happyEyeballs.tryDelayMs") != null }) {
            add("prioritizeIPv6", t("Try IPv6 first", "Thử IPv6 trước"), Kind.Switch())
            add("interleave", t("Addresses of one family in a row", "Số địa chỉ cùng loại liên tiếp"), Kind.Whole(0..INT), hint = "1")
            add("maxConcurrentTry", t("Attempts at the same time", "Số lần thử cùng lúc"), Kind.Whole(0..INT), hint = "4")
        }
    }
    add(
        "addressPortStrategy", t("Address from SRV or TXT records", "Lấy địa chỉ từ bản ghi SRV hoặc TXT"),
        choice("none", "SrvPortOnly", "SrvAddressOnly", "SrvPortAndAddress", "TxtPortOnly", "TxtAddressOnly", "TxtPortAndAddress"),
    )
    add(
        "tcpCongestion", t("Congestion control", "Thuật toán chống nghẽn"),
        Kind.Choice(listOf(Option(null, t("System default", "Theo hệ thống"))) + listOf("bbr", "cubic", "reno").map { named(it, it, it) }, free = true),
        t("Affects uploads only. The kernel must have it.", "Chỉ ảnh hưởng chiều tải lên. Nhân phải có sẵn thuật toán này."),
    )
    add(
        "tcpUserTimeout", t("Give up on unanswered data after", "Bỏ kết nối khi dữ liệu không được xác nhận sau"), Kind.Whole(0..INT, "ms"),
        t("10000 recovers faster when the network changes.", "10000 giúp hồi phục nhanh hơn khi đổi mạng."),
    )
    add(
        "tcpKeepAliveIdle", t("TCP keepalive after idle", "Giữ kết nối TCP sau khi rảnh"), Kind.Whole(-1..INT, "s"),
        t("-1 turns it off. Every probe wakes the radio.", "-1 là tắt. Mỗi lần thăm dò đều đánh thức sóng."), "45",
    )
    add("tcpKeepAliveInterval", t("TCP keepalive interval", "Chu kỳ giữ kết nối TCP"), Kind.Whole(-1..INT, "s"), hint = "45")
    add(
        "tcpFastOpen", t("TCP Fast Open", "TCP Fast Open"),
        Kind.Choice(
            listOf(
                Option(null, t("System default", "Theo hệ thống")),
                Option(JsonPrimitive(true), t("On", "Bật")), Option(JsonPrimitive(false), t("Off", "Tắt")),
            ),
        ),
        t("Saves one round trip, but some networks drop such packets.", "Bớt được một vòng đi về, nhưng có mạng chặn loại gói này."),
    )
    add(
        "tcpMptcp", t("Multipath TCP", "Multipath TCP"), Kind.Switch(),
        t("Needs kernel 5.6 or newer with MPTCP, on the server too.", "Cần nhân 5.6 trở lên có MPTCP, máy chủ cũng phải có."),
    )
    add("tcpMaxSeg", t("Largest TCP segment", "Cỡ đoạn TCP tối đa (MSS)"), Kind.Whole(0L..65535, "B"))
    add("tcpWindowClamp", t("Largest TCP window", "Cửa sổ TCP tối đa"), Kind.Whole(0..INT, "B"))
    add(
        "interface", t("Network interface", "Giao diện mạng"), Kind.Line(),
        t("Ties the connection to one interface, such as wlan0. It then stops working on other networks.", "Ghim kết nối vào một giao diện, ví dụ wlan0. Sang mạng khác sẽ không chạy."),
    )
    add(
        "mark", t("Packet mark", "Dấu gói tin (mark)"), Kind.Whole(0..INT),
        t("Android uses the mark to pick the network. Leave it empty unless you know why.", "Android dùng dấu này để chọn mạng. Hãy để trống nếu không rõ."),
    )
    add(
        "penetrate", t("Use these options for the download route too", "Áp dụng cả cho đường tải xuống riêng"), Kind.Switch(),
        t("For XHTTP with a separate download route.", "Dành cho XHTTP có đường tải xuống riêng."),
    )
    add(
        "customSockopt", t("Other socket options", "Tùy chọn socket khác"),
        Kind.Records(
            fields {
                add("type", t("Value type", "Kiểu giá trị"), Kind.Choice(listOf(named("int", "Number", "Số"), named("str", "Text", "Chữ"))), basic = true, required = true)
                add("level", t("Level", "Level"), Kind.Line(), hint = "6", basic = true)
                add("opt", t("Option number", "Số tùy chọn (opt)"), Kind.Line(), basic = true, required = true)
                add("value", t("Value", "Giá trị"), Kind.Line(), basic = true, required = true)
                add("network", t("Network", "Mạng"), Kind.Choice(listOf(Option(null, t("Any", "Tất cả"))) + listOf("tcp", "tcp4", "tcp6", "udp", "udp4", "udp6").map { named(it, it, it) }))
                add("system", t("System", "Hệ điều hành"), Kind.Choice(listOf(Option(null, t("Any", "Tất cả")), named("android", "android", "android"))))
            },
        ),
        t("Passed to setsockopt() as they are.", "Chuyển nguyên vẹn cho setsockopt()."),
    )
}
