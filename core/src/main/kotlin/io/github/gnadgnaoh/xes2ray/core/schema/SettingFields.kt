package io.github.gnadgnaoh.xes2ray.core.schema

import kotlinx.serialization.json.JsonPrimitive

/** What makes up a [Rule][io.github.gnadgnaoh.xes2ray.core.model.Rule]. */
val ruleFields = fields {
    add(
        "to", t("What to do", "Cách xử lý"),
        Kind.Choice(
            listOf(
                Option(JsonPrimitive("proxy"), t("Use the proxy", "Đi qua proxy")),
                Option(JsonPrimitive("direct"), t("Go directly", "Đi thẳng")),
                Option(JsonPrimitive("block"), t("Block", "Chặn")),
            ),
        ),
        required = true,
    )
    add(
        "domains", t("Domains", "Tên miền"), Kind.Lines(Checks.domainRule),
        t(
            "One per line. example.com also means everything below it. full:, keyword: and regexp: work as in Xray.",
            "Mỗi dòng một tên. example.com gồm cả các tên miền con. Có thể dùng full:, keyword:, regexp: như trong Xray.",
        ),
        basic = true,
    )
    add(
        "ips", t("IP addresses", "Địa chỉ IP"), Kind.Lines(Checks.addressRule),
        t("Addresses, or ranges such as 203.0.113.0/24, one per line.", "Địa chỉ, hoặc dải như 203.0.113.0/24, mỗi dòng một cái."), basic = true,
    )
    add("ports", t("Ports", "Cổng"), Kind.Line(Checks.ports), t("Such as 443,20000-30000.", "Ví dụ 443,20000-30000."), basic = true)
    add(
        "network", t("Protocol", "Giao thức"),
        Kind.Choice(listOf(Option(null, t("TCP and UDP", "TCP và UDP")), named("tcp", "TCP", "TCP"), named("udp", "UDP", "UDP"))),
        basic = true,
    )
    add("name", t("Name", "Tên"), Kind.Line(), basic = true)
}

/** What makes up [Dns][io.github.gnadgnaoh.xes2ray.core.model.Dns]. */
val dnsFields = fields {
    add(
        "remote", t("DNS servers", "Máy chủ DNS"), Kind.Lines(Checks.dnsServer),
        t(
            "One per line. They are asked through the proxy, the next one when one does not answer.",
            "Mỗi dòng một máy chủ. Được hỏi qua proxy, cái trước không trả lời thì hỏi cái sau.",
        ),
        "1.1.1.1\n8.8.8.8", basic = true,
    )
    add(
        "direct", t("DNS server outside the proxy", "Máy chủ DNS ngoài proxy"), Kind.Line(Checks.dnsServer),
        t(
            "Finds the server itself and whatever goes directly. If empty, it is the DNS of the network you are in.",
            "Dùng để tìm chính máy chủ và những gì đi thẳng. Để trống thì dùng DNS của mạng đang kết nối.",
        ),
        basic = true,
    )
    add(
        "hosts", t("Fixed addresses", "Địa chỉ cố định"), Kind.Headers(hostAllowed = true, check = Checks.host),
        t("One per line, such as nas.example.com: 192.168.1.5", "Mỗi dòng một cái, ví dụ nas.example.com: 192.168.1.5"), basic = true,
    )
}
