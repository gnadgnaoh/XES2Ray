package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.flag
import io.github.gnadgnaoh.xes2ray.core.json
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonPrimitive

internal const val INT = Int.MAX_VALUE.toLong()

private fun network(vararg names: String): (Here) -> Boolean = { (it.scope.text("network") ?: "raw") in names }

internal fun named(value: String, en: String, vi: String) = Option(JsonPrimitive(value), t(en, vi))

private val host = t("Host", "Host")
private val hostHelp = t(
    "Domain sent in the HTTP request. Empty means the SNI, or the address.",
    "Tên miền gửi trong yêu cầu HTTP. Để trống thì dùng SNI, hoặc địa chỉ máy chủ.",
)
private val path = t("Path", "Đường dẫn")
private val headers = t("Extra headers", "Header thêm")

/** How the bytes travel: `network` and the settings of each transport. */
internal val transportFields = fields {
    add(
        "network", t("Transport", "Kiểu truyền tải"),
        Kind.Choice(
            listOf(
                Option(null, t("RAW (plain TCP)", "RAW (TCP thuần)")),
                named("xhttp", "XHTTP", "XHTTP"),
                named("ws", "WebSocket", "WebSocket"),
                named("httpupgrade", "HTTPUpgrade", "HTTPUpgrade"),
                named("grpc", "gRPC", "gRPC"),
                named("kcp", "mKCP (UDP)", "mKCP (UDP)"),
                named("hysteria", "Hysteria (QUIC)", "Hysteria (QUIC)"),
                named("xdrive", "XDRIVE (cloud storage)", "XDRIVE (kho lưu trữ đám mây)"),
            ),
        ),
        t(
            "Must match the server. Through a CDN use XHTTP or WebSocket.",
            "Phải giống máy chủ. Đi qua CDN thì dùng XHTTP hoặc WebSocket.",
        ),
        basic = true,
    )
    inside("rawSettings.header.", network("raw")) { raw() }
    inside("wsSettings.", network("ws")) {
        add("host", host, Kind.Line(Checks.host), hostHelp, basic = true)
        add(
            "path", path, Kind.Line(),
            t(
                "Add ?ed=2048 to send the first data together with the handshake, if the server supports it.",
                "Thêm ?ed=2048 để gửi dữ liệu đầu cùng lúc bắt tay, nếu máy chủ hỗ trợ.",
            ),
            "/", basic = true,
        )
        add("headers", headers, Kind.Headers())
        add(
            "heartbeatPeriod", t("Ping interval", "Chu kỳ ping"), Kind.Whole(0..INT, "s"),
            t("Each ping wakes the radio. Leave empty to save battery.", "Mỗi lần ping đánh thức sóng. Để trống cho đỡ tốn pin."),
            "0",
        )
    }
    inside("httpupgradeSettings.", network("httpupgrade")) {
        add("host", host, Kind.Line(Checks.host), hostHelp, basic = true)
        add("path", path, Kind.Line(), hint = "/", basic = true)
        add("headers", headers, Kind.Headers())
    }
    inside("grpcSettings.", network("grpc")) { grpc() }
    inside("kcpSettings.", network("kcp")) { kcp() }
    inside("hysteriaSettings.", network("hysteria")) {
        add("auth", t("Password", "Mật khẩu"), Kind.Line(secret = true), basic = true)
        add("udpIdleTimeout", t("UDP idle timeout", "Thời gian chờ UDP"), Kind.Whole(2L..600, "s"), hint = "60")
    }
    inside("xhttpSettings.", network("xhttp")) {
        xhttp()
        add(
            "downloadSettings", t("Separate download route", "Đường tải xuống riêng"),
            Kind.Part(json("port" to 443, "network" to "xhttp", "security" to "tls")),
            t(
                "Downloads come over another address, for example through a CDN while uploads go straight to the server.",
                "Tải xuống đi qua địa chỉ khác, ví dụ qua CDN còn tải lên thì đi thẳng tới máy chủ.",
            ),
            shown = { it.scope.text("xhttpSettings.mode") != "stream-one" },
        )
    }
    inside("xdriveSettings.", network("xdrive")) { xdrive() }
}

private fun Fields.raw() {
    val disguised: (Here) -> Boolean = { it.scope.text("rawSettings.header.type") == "http" }
    add(
        "type", t("HTTP disguise", "Ngụy trang HTTP"),
        Kind.Choice(listOf(Option(null, t("Off", "Tắt")), named("http", "HTTP/1.1 request", "Yêu cầu HTTP/1.1"))),
        t(
            "Puts a fake HTTP request in front of the connection. The server must do the same.",
            "Chèn một yêu cầu HTTP giả vào đầu kết nối. Máy chủ phải bật giống vậy.",
        ),
        basic = true,
    )
    inside("request.", disguised) {
        add("path", path, Kind.Lines(), t("One per line, picked at random.", "Mỗi dòng một đường dẫn, chọn ngẫu nhiên."), "/", basic = true)
        add(
            "headers", t("Request headers", "Header yêu cầu"), Kind.Headers(lists = true, hostAllowed = true),
            t("One per line, for example Host: example.com", "Mỗi dòng một header, ví dụ Host: example.com"), basic = true,
        )
        add("method", t("Request method", "Phương thức"), Kind.Line(), hint = "GET")
        add("version", t("Request version", "Phiên bản yêu cầu"), Kind.Line(), hint = "1.1")
    }
    inside("response.", disguised) {
        add("version", t("Response version", "Phiên bản phản hồi"), Kind.Line(), hint = "1.1")
        add("status", t("Response status", "Mã phản hồi"), Kind.Line(), hint = "200")
        add("reason", t("Response reason", "Lý do phản hồi"), Kind.Line(), hint = "OK")
        add("headers", t("Response headers", "Header phản hồi"), Kind.Headers(lists = true, hostAllowed = true))
    }
}

private fun Fields.grpc() {
    add("serviceName", t("Service name", "Tên dịch vụ (serviceName)"), Kind.Line(), basic = true)
    add("authority", t("Authority", "Authority"), Kind.Line(), hostHelp, basic = true)
    add(
        "multiMode", t("Multi mode", "Chế độ multi"), Kind.Switch(),
        t("Faster in some cases. The server must support it.", "Nhanh hơn trong một số trường hợp. Máy chủ phải hỗ trợ."), basic = true,
    )
    add("user_agent", t("User agent", "User agent"), Kind.Line())
    add(
        "idle_timeout", t("Ping after idle", "Ping khi rảnh quá"), Kind.Whole(0..INT, "s"),
        t("Finds dead connections sooner, but wakes the radio.", "Phát hiện kết nối chết sớm hơn, nhưng đánh thức sóng."), "0",
    )
    add("health_check_timeout", t("Ping timeout", "Thời gian chờ ping"), Kind.Whole(0..INT, "s"), hint = "20")
    add("permit_without_stream", t("Ping without streams", "Ping cả khi không có luồng"), Kind.Switch())
    add("initial_windows_size", t("Initial window", "Cửa sổ ban đầu"), Kind.Whole(0..INT, "B"), hint = "65535")
}

private fun Fields.kcp() {
    add("mtu", t("MTU", "MTU"), Kind.Whole(21L..9000, "B"), hint = "1350", basic = true)
    add(
        "tti", t("Send interval", "Chu kỳ gửi (TTI)"), Kind.Whole(10L..1000, "ms"),
        t("Smaller reacts faster and uses more data and battery.", "Nhỏ thì phản hồi nhanh hơn nhưng tốn dữ liệu và pin hơn."), "50", basic = true,
    )
    add("uplinkCapacity", t("Upload capacity", "Băng thông tải lên"), Kind.Whole(0..INT, "MB/s"), hint = "5")
    add("downlinkCapacity", t("Download capacity", "Băng thông tải xuống"), Kind.Whole(0..INT, "MB/s"), hint = "20")
    add("cwndMultiplier", t("Window multiplier", "Hệ số cửa sổ nghẽn"), Kind.Whole(1..INT), hint = "1")
    add("maxSendingWindow", t("Largest sending window", "Cửa sổ gửi lớn nhất"), Kind.Whole(21..INT, "B"), hint = "2097152")
}

private fun Fields.xhttp() {
    val scope = "xhttpSettings"
    add("host", host, Kind.Line(Checks.host), hostHelp, basic = true)
    add("path", path, Kind.Line(), hint = "/", basic = true)
    add(
        "mode", t("Mode", "Chế độ"), choice("auto", "packet-up", "stream-up", "stream-one"),
        t(
            "auto means packet-up, or stream-one with REALITY. If the server accepts it, stream-one or stream-up uploads faster and with much less memory.",
            "auto nghĩa là packet-up, còn với REALITY là stream-one. Nếu máy chủ nhận, stream-one hoặc stream-up tải lên nhanh hơn và ít tốn RAM hơn nhiều.",
        ),
        basic = true,
    )
    add("headers", headers, Kind.Headers())
    add(
        "uplinkHTTPMethod", t("Upload method", "Phương thức tải lên"), choice("POST", "GET", "PUT", "PATCH", free = true),
        t("GET works in packet-up mode only.", "GET chỉ dùng được ở chế độ packet-up."),
    )
    add(
        "scMaxEachPostBytes", t("Largest upload request", "Cỡ tối đa mỗi yêu cầu tải lên"), Kind.Span(1..INT, "B"),
        t(
            "packet-up only. Large values can use hundreds of MB of memory while uploading on a slow network.",
            "Chỉ cho packet-up. Giá trị lớn có thể tốn hàng trăm MB RAM khi tải lên trên mạng chậm.",
        ),
        "1000000",
    )
    add("scMinPostsIntervalMs", t("Pause between upload requests", "Khoảng nghỉ giữa các yêu cầu tải lên"), Kind.Span(0..INT, "ms"), hint = "30")
    add(
        "noGRPCHeader", t("No gRPC header", "Bỏ header gRPC"), Kind.Switch(),
        t("Uploads look like gRPC unless this is on.", "Luồng tải lên giả làm gRPC, trừ khi bật mục này."),
    )

    add("xPaddingBytes", t("Padding size", "Cỡ đệm (padding)"), Kind.Span(1..INT, "B"), hint = "100-1000")
    add(
        "xPaddingObfsMode", t("Custom padding", "Đệm tùy chỉnh"), Kind.Switch(),
        t("Lets you choose where and how the padding is written.", "Cho phép chọn chỗ đặt và cách tạo phần đệm."),
    )
    inside("", { it.scope.flag("$scope.xPaddingObfsMode") }) {
        add("xPaddingPlacement", t("Padding goes in", "Đặt phần đệm ở"), choice("queryInHeader", "query", "header", "cookie"))
        add("xPaddingKey", t("Padding name", "Tên tham số đệm"), Kind.Line(), hint = "x_padding")
        add("xPaddingHeader", t("Padding header", "Header chứa đệm"), Kind.Line(), hint = "X-Padding")
        add("xPaddingMethod", t("Padding content", "Nội dung đệm"), choice("repeat-x", "tokenish"))
    }

    add("sessionIDPlacement", t("Session ID goes in", "Đặt mã phiên ở"), choice("path", "query", "header", "cookie"))
    add(
        "sessionIDKey", t("Session ID name", "Tên tham số mã phiên"), Kind.Line(), hint = "x_session / X-Session",
        shown = { it.scope.text("$scope.sessionIDPlacement") != null },
    )
    add(
        "sessionIDTable", t("Session ID characters", "Bộ ký tự mã phiên"),
        Kind.Choice(
            listOf(Option(null, t("UUID (default)", "UUID (mặc định)"))) +
                listOf("Base62", "base36", "BASE36", "hex", "HEX", "alphabet", "Alphabet", "ALPHABET", "number").map { named(it, it, it) },
            free = true,
        ),
        t("A name from the list, or the characters themselves.", "Một tên trong danh sách, hoặc chính các ký tự muốn dùng."),
    )
    add(
        "sessionIDLength", t("Session ID length", "Độ dài mã phiên"), Kind.Span(1L..256),
        shown = { it.scope.text("$scope.sessionIDTable") != null },
    )
    add("seqPlacement", t("Sequence number goes in", "Đặt số thứ tự ở"), choice("path", "query", "header", "cookie"))
    add(
        "seqKey", t("Sequence number name", "Tên tham số số thứ tự"), Kind.Line(), hint = "x_seq / X-Seq",
        shown = { it.scope.text("$scope.seqPlacement") != null },
    )
    add(
        "uplinkDataPlacement", t("Upload data goes in", "Đặt dữ liệu tải lên ở"), choice("auto", "body", "header", "cookie"),
        t("header and cookie work in packet-up mode only.", "header và cookie chỉ dùng được ở chế độ packet-up."),
    )
    inside("", { it.scope.text("$scope.uplinkDataPlacement") in setOf("header", "cookie") }) {
        add("uplinkDataKey", t("Upload data name", "Tên tham số dữ liệu"), Kind.Line(), hint = "X-Data / x_data")
        add("uplinkChunkSize", t("Upload data per item", "Dữ liệu mỗi phần"), Kind.Span(64..INT, "B"))
    }
    inside("xmux.") { xmux("3 connections", "3 kết nối") }
    add(
        "h2Params", t("HTTP/2 options", "Tùy chọn HTTP/2"), Kind.Raw("""{"MaxReceiveBufferPerStream": 4194303}"""),
        t("Those of Go's HTTP2Config, with durations in nanoseconds.", "Theo HTTP2Config của Go, thời gian tính bằng nano giây."),
    )
}

/** Reuse of HTTP connections, the same for XHTTP and XDRIVE. [en] and [vi] describe the default. */
private fun Fields.xmux(en: String, vi: String) {
    add(
        "maxConnections", t("XMUX: number of connections", "XMUX: số kết nối"), Kind.Span(0..INT),
        t(
            "Default: $en. Cannot be used together with streams per connection.",
            "Mặc định: $vi. Không dùng chung với số luồng mỗi kết nối.",
        ),
    )
    add("maxConcurrency", t("XMUX: streams per connection", "XMUX: số luồng mỗi kết nối"), Kind.Span(0..INT))
    add("cMaxReuseTimes", t("XMUX: uses per connection", "XMUX: số lần dùng lại mỗi kết nối"), Kind.Span(0..INT), hint = "0")
    add("hMaxRequestTimes", t("XMUX: requests per connection", "XMUX: số yêu cầu mỗi kết nối"), Kind.Span(0..INT), hint = "600-900")
    add("hMaxReusableSecs", t("XMUX: connection lifetime", "XMUX: tuổi thọ kết nối"), Kind.Span(0..INT, "s"), hint = "1800-3000")
    add(
        "hKeepAlivePeriod", t("XMUX: keepalive", "XMUX: chu kỳ giữ kết nối"), Kind.Whole(-1..INT, "s"),
        t(
            "-1 turns it off. Smaller values find a dead connection sooner but wake the radio more often.",
            "-1 là tắt. Giá trị nhỏ phát hiện kết nối chết sớm hơn nhưng đánh thức sóng nhiều hơn.",
        ),
        "45 (H2), 10 (H3)",
    )
}

private fun Fields.xdrive() {
    val service: (String) -> (Here) -> Boolean = { name -> { it.scope.text("xdriveSettings.service") == name } }
    add(
        "service", t("Storage service", "Dịch vụ lưu trữ"),
        Kind.Choice(
            listOf(
                named("google-drive", "Google Drive", "Google Drive"), named("s3", "S3", "S3"),
                named("template", "Own template", "Mẫu tự viết"), named("local", "Local folder", "Thư mục cục bộ"),
            ),
        ),
        t("Traffic is passed through files on this service.", "Dữ liệu được chuyển qua các tệp trên dịch vụ này."),
        basic = true, required = true,
    )
    add("remoteFolder", t("Folder", "Thư mục"), Kind.Line(), basic = true)
    add(
        "secrets", t("Secrets", "Khóa bí mật"), Kind.Lines(secret = true),
        t(
            "One per line. Google Drive: client ID, client secret, refresh token. S3: access key ID, secret access key, session token.",
            "Mỗi dòng một khóa. Google Drive: client ID, client secret, refresh token. S3: access key ID, secret access key, session token.",
        ),
        basic = true,
    )
    inside("s3.", service("s3")) {
        add("endpoint", t("S3 endpoint", "Địa chỉ S3 (endpoint)"), Kind.Line(Checks.webAddress), hint = "https://…", basic = true, required = true)
        add("region", t("S3 region", "Vùng S3"), Kind.Line(), hint = "us-east-1", basic = true)
        add("bucket", t("S3 bucket", "Bucket S3"), Kind.Line(), basic = true, required = true)
        add("pathStyle", t("Bucket in the path", "Bucket nằm trong đường dẫn"), Kind.Switch(byDefault = true))
    }
    add("template", t("Template", "Mẫu"), Kind.Raw("{}"), basic = true, required = true, shown = service("template"))
    add("segmentBytes", t("Segment size", "Cỡ mỗi đoạn"), Kind.Whole(0..UInt.MAX_VALUE.toLong(), "B"))
    add("flushIntervalMs", t("Upload interval", "Chu kỳ tải lên"), Kind.Whole(0..INT, "ms"))
    add("pollIntervalMs", t("Shortest poll interval", "Chu kỳ hỏi ngắn nhất"), Kind.Whole(0..INT, "ms"))
    add("maxPollIntervalMs", t("Longest poll interval", "Chu kỳ hỏi dài nhất"), Kind.Whole(0..INT, "ms"))
    add("sessionTtlSeconds", t("Session lifetime", "Tuổi thọ phiên"), Kind.Whole(0..INT, "s"))
    add("concurrency", t("Parallel requests", "Số yêu cầu song song"), Kind.Whole(0..INT))
    add("eagerWindowMs", t("Eager window", "Khoảng tải sớm"), Kind.Whole(0..INT, "ms"))
    add("holeTimeoutMs", t("Missing segment timeout", "Thời gian chờ đoạn bị thiếu"), Kind.Whole(0..INT, "ms"))
    inside("xmux.") { xmux("1 connection, 4 for Google Drive", "1 kết nối, riêng Google Drive là 4") }
}
