package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.jsonList
import io.github.gnadgnaoh.xes2ray.core.text

private fun security(name: String): (Here) -> Boolean = { it.scope.text("security") == name }

private val sni = t("SNI (server name)", "SNI (tên miền TLS)")
private val fingerprint = t("Browser to imitate", "Giả làm trình duyệt (fingerprint)")

private val browsers = listOf("chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized")
private val exactBrowsers = listOf(
    "hellochrome_155", "hellochrome_133", "hellochrome_131", "hellochrome_120", "hellofirefox_148", "hellofirefox_120",
    "hellosafari_26_3", "helloios_14", "helloios_13", "helloedge_106", "hello360_11_0", "helloqq_11_1",
)

/** TLS and REALITY. */
internal val securityFields = fields {
    add(
        "security", t("Security", "Bảo mật"),
        Kind.Choice(listOf(Option(null, t("None", "Không")), named("tls", "TLS", "TLS"), named("reality", "REALITY", "REALITY"))),
        t(
            "None is allowed only with VLESS encryption or a server on the local network.",
            "Chỉ được chọn Không khi có VLESS encryption hoặc máy chủ nằm trong mạng nội bộ.",
        ),
        basic = true,
    )
    inside("tlsSettings.", security("tls")) { tls() }
    inside("realitySettings.", security("reality")) { reality() }
}

private fun Fields.tls() {
    add(
        "serverName", sni, Kind.Line(Checks.host),
        t("Empty means the address, if that is a domain.", "Để trống thì dùng địa chỉ máy chủ, nếu là tên miền."), basic = true,
    )
    add(
        "fingerprint", fingerprint, choice("chrome", *(browsers.drop(1) + "randomizednoalpn" + "unsafe" + exactBrowsers).toTypedArray(), free = true),
        t("unsafe means no imitation.", "unsafe nghĩa là không giả gì cả."), basic = true,
    )
    add(
        "alpn", t("ALPN", "ALPN"),
        Kind.Choice(
            listOf(
                Option(null, t("Automatic", "Tự động")),
                Option(jsonList("h2", "http/1.1"), t("h2, http/1.1", "h2, http/1.1")),
                Option(jsonList("h2"), t("h2", "h2")),
                Option(jsonList("http/1.1"), t("http/1.1", "http/1.1")),
                Option(jsonList("h3"), t("h3 only (QUIC)", "chỉ h3 (QUIC)")),
                Option(jsonList("h3", "h2"), t("h3, h2", "h3, h2")),
                Option(jsonList("h3", "h2", "http/1.1"), t("h3, h2, http/1.1", "h3, h2, http/1.1")),
            ),
        ),
        t(
            "XHTTP uses HTTP/3 over QUIC only when this is h3 alone. With \"h3, h2\" it uses HTTP/2 over TCP.",
            "XHTTP chỉ chạy HTTP/3 qua QUIC khi chọn đúng một mình h3. Chọn \"h3, h2\" thì vẫn là HTTP/2 qua TCP.",
        ),
        basic = true,
    )
    add(
        "pinnedPeerCertSha256", t("Certificate SHA-256", "SHA-256 của chứng chỉ"), Kind.Line(Checks.certificatePins),
        t(
            "Accepts exactly this certificate, also a self-signed one. Separate several with commas. This replaces \"allow insecure\".",
            "Chỉ chấp nhận đúng chứng chỉ này, kể cả loại tự ký. Nhiều mã thì cách nhau bằng dấu phẩy. Mục này thay cho \"allow insecure\" cũ.",
        ),
    )
    add(
        "verifyPeerCertByName", t("Name to check in the certificate", "Tên cần có trong chứng chỉ"), Kind.Line(),
        t("Use it when the SNI is not the real name. Separate several with commas.", "Dùng khi SNI không phải tên thật. Nhiều tên thì cách nhau bằng dấu phẩy."),
    )
    add(
        "echConfigList", t("Encrypted SNI (ECH)", "Mã hóa SNI (ECH)"), Kind.Line(),
        t(
            "An ECHConfig, or where to look it up, such as https://1.1.1.1/dns-query",
            "Chuỗi ECHConfig, hoặc nơi tra nó, ví dụ https://1.1.1.1/dns-query",
        ),
    )
    add("echSockopt", t("Socket options of the ECH lookup", "Tùy chọn socket khi tra ECH"), Kind.Raw("{}"))
    add(
        "useSystemCA", t("Trust the phone's certificates", "Tin chứng chỉ của điện thoại"), Kind.Switch(),
        t("Xray has its own list of authorities and uses that by default. XES2Ray Core always uses the phone's.", "Xray có sẵn danh sách tổ chức cấp chứng chỉ riêng và mặc định dùng danh sách đó. XES2Ray Core luôn dùng của điện thoại."),
    )
    add("certificates", t("Own CA certificate (PEM)", "Chứng chỉ CA riêng (PEM)"), Kind.Authorities)
    add(
        "disableSystemRoot", t("Trust only the own CA", "Chỉ tin CA riêng"), Kind.Switch(),
        shown = { it.scope.at("tlsSettings.certificates") != null },
    )
    add("minVersion", t("Lowest TLS version", "Phiên bản TLS thấp nhất"), choice("1.2", "1.3", "1.1", "1.0"))
    add("maxVersion", t("Highest TLS version", "Phiên bản TLS cao nhất"), choice("1.3", "1.2", "1.1", "1.0"))
    add("cipherSuites", t("Cipher suites", "Bộ mã hóa (cipher suites)"), Kind.Line(), t("Separate several with colons.", "Nhiều bộ thì cách nhau bằng dấu hai chấm."))
    add("curvePreferences", t("Key exchange curves", "Đường cong trao đổi khóa"), Kind.Lines(), t("One per line, such as X25519MLKEM768", "Mỗi dòng một tên, ví dụ X25519MLKEM768"))
    add("enableSessionResumption", t("Session resumption", "Nối lại phiên TLS"), Kind.Switch())
}

private fun Fields.reality() {
    add(
        "serverName", sni, Kind.Line(Checks.host),
        t("One of the names in serverNames on the server.", "Một trong các tên ở serverNames trên máy chủ."), basic = true, required = true,
    )
    add("fingerprint", fingerprint, choice("chrome", *(browsers.drop(1) + exactBrowsers).toTypedArray(), free = true), basic = true)
    add("publicKey", t("Public key", "Khóa công khai (public key)"), Kind.Line(Checks.key(32), clean = Checks.base64Url), basic = true, required = true)
    add("shortId", t("Short ID", "Short ID"), Kind.Line(Checks.shortId), basic = true)
    add(
        "spiderX", t("Crawler path", "Đường dẫn dò (spiderX)"), Kind.Line(Checks.spiderX),
        t("Different for each user is best.", "Mỗi người dùng nên đặt khác nhau."), "/",
    )
    add(
        "mldsa65Verify", t("Post-quantum key", "Khóa hậu lượng tử (mldsa65Verify)"), Kind.Line(Checks.key(1952), clean = Checks.base64Url),
        t("Only if the server has mldsa65Seed.", "Chỉ điền khi máy chủ có mldsa65Seed."),
    )
}
