package io.github.gnadgnaoh.xes2ray.core.schema

import io.github.gnadgnaoh.xes2ray.core.at
import io.github.gnadgnaoh.xes2ray.core.flag
import io.github.gnadgnaoh.xes2ray.core.text
import kotlinx.serialization.json.JsonPrimitive

private val password = t("Password", "Mật khẩu")

private val sudoku = fields {
    add("password", password, Kind.Line(secret = true), basic = true)
    add("ascii", t("Looks like", "Trông giống"), choice("prefer_entropy", "prefer_ascii"), basic = true)
    add("customTable", t("Custom table", "Bảng tùy chỉnh"), Kind.Line())
    add("customTables", t("Custom tables", "Các bảng tùy chỉnh"), Kind.Lines())
    add("paddingMin", t("Least padding", "Đệm ít nhất"), Kind.Whole(0L..100, "%"), hint = "0")
    add("paddingMax", t("Most padding", "Đệm nhiều nhất"), Kind.Whole(0L..100, "%"), hint = "0")
}

private val sudokuHelp = t(
    "Makes the data look like text or like low-entropy bytes instead of random noise.",
    "Làm dữ liệu trông giống chữ hoặc byte có quy luật, thay vì nhiễu ngẫu nhiên.",
)
private val customHelp = t("Own bytes before the first data, for both sides.", "Tự đặt các byte gửi trước dữ liệu đầu tiên, cho cả hai phía.")

private val playerProfiles = Kind.Records(
    fields {
        add("username", t("Player name", "Tên người chơi"), Kind.Line(Checks.playerName), basic = true, required = true)
        add("uuid", t("UUID", "UUID"), Kind.Line(Checks.uuid), basic = true, required = true)
        add("texturesValue", t("Textures", "Dữ liệu skin (textures)"), Kind.Line(), basic = true, required = true)
        add("texturesSignature", t("Signature of the textures", "Chữ ký của dữ liệu skin"), Kind.Line(), basic = true, required = true)
    },
)

private val minecraftVersions = listOf("1.21.1", "1.21.3", "1.21.4", "1.21.5", "1.21.6", "1.21.8", "1.21.9", "1.21.11", "26.1", "26.2", "26.3")
    .mapIndexed { i, version -> Option(JsonPrimitive(767 + i), t(version, version)) }

private val minecraftPadding = Kind.Records(
    fields {
        add("direction", t("From", "Bên gửi"), Kind.Choice(listOf(named("c2s", "Phone", "Điện thoại"), named("s2c", "Server", "Máy chủ"))), basic = true, required = true)
        add("length", t("Size", "Cỡ"), Kind.Span(3L..8_388_608, "B", asText = true), basic = true, required = true)
        add("delay", t("Pause before it", "Nghỉ trước khi gửi"), Kind.Span(0L..10_000, "ms", asText = true), basic = true)
    },
)

private val tcpLayers = Kind.Layers(
    listOf(
        Layer(
            "fragment", t("Fragment", "Cắt nhỏ gói (fragment)"),
            t("Splits the first packets so that filters cannot read the SNI.", "Chia nhỏ các gói đầu để bộ lọc không đọc được SNI."),
            fields {
                add(
                    "packets", t("What to split", "Cắt gói nào"),
                    Kind.Choice(
                        listOf(
                            named("tlshello", "TLS hello only", "Chỉ gói chào TLS"), named("1-1", "First write", "Lần ghi đầu"),
                            named("1-3", "First three writes", "Ba lần ghi đầu"), Option(null, t("Everything", "Tất cả")),
                        ),
                        free = true,
                    ),
                    basic = true,
                )
                add("length", t("Piece size", "Cỡ mỗi mảnh"), Kind.Span(1..INT, "B"), basic = true)
                add("delay", t("Pause between pieces", "Khoảng nghỉ giữa các mảnh"), Kind.Span(0..INT, "ms"), basic = true)
                add("lengths", t("Size of each piece in turn", "Cỡ từng mảnh lần lượt"), Kind.Lines(), t("One per line, such as 3-5. The last one repeats.", "Mỗi dòng một giá trị, ví dụ 3-5. Giá trị cuối được lặp lại."))
                add("delays", t("Pause after each piece in turn", "Khoảng nghỉ sau từng mảnh"), Kind.Lines(), t("One per line. The last one repeats.", "Mỗi dòng một giá trị. Giá trị cuối được lặp lại."))
                add("maxSplit", t("Most pieces", "Số mảnh tối đa"), Kind.Span(0..INT), hint = "0")
            },
        ),
        Layer("sudoku", t("Sudoku", "Sudoku"), sudokuHelp, sudoku),
        Layer(
            "header-custom", t("Custom header", "Phần đầu tùy chỉnh"), customHelp,
            fields {
                add("clients", t("From the phone", "Từ điện thoại"), Kind.Raw("""[[{"type": "str", "packet": "GET / HTTP/1.1\r\n\r\n"}]]"""), basic = true)
                add("servers", t("From the server", "Từ máy chủ"), Kind.Raw("""[[{"rand": 16}]]"""), basic = true)
                add("errors", t("On error", "Khi lỗi"), Kind.Raw("""[[{"rand": 16}]]"""))
            },
        ),
        Layer(
            "xmc", t("Minecraft", "Minecraft"), t("Looks like a Minecraft client.", "Trông giống người chơi Minecraft."),
            fields {
                add("hostname", t("Server name", "Tên máy chủ"), Kind.Line(), basic = true)
                inside("", { it.scope.at("yggdrasil") == null }) {
                    add("password", password, Kind.Line(secret = true), basic = true, required = true)
                    add(
                        "profiles", t("Player profiles", "Hồ sơ người chơi"), playerProfiles,
                        t("Real accounts, as Mojang's session server describes them.", "Tài khoản có thật, lấy đúng như máy chủ phiên của Mojang trả về."),
                        basic = true, required = true,
                    )
                }
                add("protocolVersion", t("Version of the game", "Phiên bản trò chơi"), Kind.Choice(listOf(Option(null, t("Ask the server", "Hỏi máy chủ"))) + minecraftVersions))
                add("noPadding", t("No padding at the start", "Không đệm lúc bắt đầu"), Kind.Switch())
                add(
                    "paddings", t("Padding at the start", "Đệm lúc bắt đầu"), minecraftPadding,
                    t("In this order. The server needs the same list.", "Gửi theo thứ tự này. Máy chủ phải có danh sách giống vậy."),
                    shown = { !it.scope.flag("noPadding") },
                )
                add("dataChannel", t("Channel for the data", "Kênh chở dữ liệu"), Kind.Line(Checks.minecraftName), hint = "xmc:data")
                add("paddingChannel", t("Channel for the padding", "Kênh chở phần đệm"), Kind.Line(Checks.minecraftName), hint = "xmc:pad")
                add(
                    "yggdrasil", t("Login at another server (Yggdrasil)", "Đăng nhập máy chủ khác (Yggdrasil)"),
                    Kind.Raw("""{"api": "https://skin.example.com/api/yggdrasil", "username": "Steve", "password": "secret"}"""),
                    t("Instead of the password and the profiles.", "Dùng thay cho mật khẩu và hồ sơ người chơi."),
                )
            },
        ),
        Layer(
            "proxy-protocol", t("PROXY protocol", "PROXY protocol"),
            t("Tells a relay in front of the server which address the connection comes from.", "Báo cho trạm trung chuyển đứng trước máy chủ biết kết nối đến từ địa chỉ nào."),
            fields {
                add("version", t("Version", "Phiên bản"), Kind.Choice(listOf(Option(null, t("2 (default)", "2 (mặc định)")), Option(JsonPrimitive(1), t("1", "1")))), basic = true)
            },
        ),
    ),
)

private val noiseItems = Kind.Records(
    fields {
        add(
            "type", t("Content", "Nội dung"),
            Kind.Choice(
                listOf(
                    Option(null, t("Random bytes", "Byte ngẫu nhiên")), named("str", "Text", "Chữ"), named("hex", "Hex", "Hex"),
                    named("base64", "Base64", "Base64"), named("exp", "Expression", "Biểu thức"),
                ),
            ),
            basic = true,
        )
        add("rand", t("Size", "Cỡ"), Kind.Span(0..INT, "B"), basic = true, shown = { it.scope.text("type") == null })
        add("randRange", t("Byte values", "Khoảng giá trị byte"), Kind.Span(0L..255), hint = "0-255", shown = { it.scope.text("type") == null })
        add("packet", t("Data", "Dữ liệu"), Kind.Line(clean = { it }), basic = true, shown = { it.scope.text("type") != null })
        add("delay", t("Pause after it", "Nghỉ sau khi gửi"), Kind.Span(0..INT, "ms"), basic = true)
    },
)

private val turnServers = Kind.Records(
    fields {
        add("server", t("Address", "Địa chỉ"), Kind.Line(Checks.turnServer), hint = "turn.example.com:3478", basic = true, required = true)
        add("username", t("User name", "Tên đăng nhập"), Kind.Line(), basic = true, required = true)
        add("password", password, Kind.Line(secret = true), basic = true, required = true)
    },
)

private val udpLayers = Kind.Layers(
    listOf(
        Layer(
            "salamander", t("Salamander", "Salamander"),
            t("Scrambles QUIC, as Hysteria 2 does.", "Xáo trộn QUIC, giống Hysteria 2."),
            fields {
                add("password", password, Kind.Line(secret = true), basic = true, required = true)
                add("packetSize", t("Split long headers (Gecko)", "Cắt nhỏ gói bắt tay (Gecko)"), Kind.Span(0L..2048, "B"))
            },
        ),
        Layer(
            "udphop", t("Port hopping", "Nhảy cổng"),
            t("Changes the UDP port every few seconds.", "Đổi cổng UDP sau mỗi vài giây."),
            fields {
                add(
                    "mode", t("What changes", "Đổi cái gì"),
                    Kind.Choice(
                        listOf(
                            named("intervalRemote", "Server port", "Cổng máy chủ"), named("intervalLocal", "Phone port", "Cổng điện thoại"),
                            named("intervalLocal,intervalRemote", "Both", "Cả hai"),
                            named("perConnRemote", "Server port, once per connection", "Cổng máy chủ, mỗi kết nối một lần"),
                        ),
                        free = true,
                    ),
                    basic = true, required = true,
                )
                add("remotePorts", t("Server ports", "Các cổng máy chủ"), Kind.Line(Checks.ports), t("Such as 20000-50000", "Ví dụ 20000-50000"), basic = true)
                add("remoteIPs", t("Server addresses", "Các địa chỉ máy chủ"), Kind.Lines(Checks.addressRange))
                add("interval", t("Interval", "Chu kỳ"), Kind.Span(5..INT, "s"), hint = "30", basic = true)
            },
        ),
        Layer(
            "noise", t("Noise", "Gói nhiễu"), t("Sends junk packets before the real data.", "Gửi gói rác trước dữ liệu thật."),
            fields {
                add("noise", t("Packets", "Các gói"), noiseItems, basic = true)
                add("reset", t("Send again after", "Gửi lại sau"), Kind.Span(0..INT, "s"), hint = "0")
                add("script", t("Lua script", "Mã Lua"), Kind.Line(clean = { it }), t("Used instead of the packets above.", "Dùng thay cho các gói ở trên."))
            },
        ),
        Layer(
            "mkcp-legacy", t("mKCP header", "Phần đầu mKCP"),
            t("The header and seed options of older versions.", "Tùy chọn header và seed của các bản cũ."),
            fields {
                add(
                    "header", t("Looks like", "Giả làm"),
                    Kind.Choice(
                        listOf(Option(null, t("Nothing, encrypted with the password", "Không, chỉ mã hóa bằng mật khẩu"))) +
                            listOf("dns", "dtls", "srtp", "utp", "wechat", "wireguard").map { named(it, it, it) },
                    ),
                    basic = true,
                )
                add("value", t("Password, or domain for dns", "Mật khẩu, hoặc tên miền nếu là dns"), Kind.Line(), basic = true)
            },
        ),
        Layer("sudoku", t("Sudoku", "Sudoku"), sudokuHelp, sudoku),
        Layer(
            "header-custom", t("Custom header", "Phần đầu tùy chỉnh"), customHelp,
            fields {
                add("client", t("From the phone", "Từ điện thoại"), Kind.Raw("""[{"rand": 8}]"""), basic = true)
                add("server", t("From the server", "Từ máy chủ"), Kind.Raw("""[{"rand": 8}]"""), basic = true)
                add("mode", t("Placement", "Cách đặt"), choice("prefix", "standalone"))
            },
        ),
        Layer(
            "xdns", t("DNS tunnel", "Đường hầm DNS"),
            t("Carries the data in DNS queries. mKCP only, very slow.", "Chở dữ liệu trong truy vấn DNS. Chỉ dùng với mKCP, rất chậm."),
            fields {
                add("domains", t("Domains", "Tên miền"), Kind.Raw("""[{"names": ["t.example.com"]}]"""), basic = true, required = true)
                add("resolvers", t("DNS servers", "Máy chủ DNS"), Kind.Raw("""[{"addrs": ["udp://8.8.8.8:53"]}]"""), basic = true, required = true)
                add("extraPoll", t("Extra queries", "Số truy vấn thêm"), Kind.Whole(0L..3), hint = "0")
            },
        ),
        Layer(
            "xicmp", t("ICMP tunnel", "Đường hầm ICMP"), t("Carries the data in ping packets. Root only.", "Chở dữ liệu trong gói ping. Chỉ dùng khi có root."),
            fields {
                add("dgram", t("Without raw sockets", "Không dùng raw socket"), Kind.Switch())
                add("ips", t("Server addresses", "Các địa chỉ máy chủ"), Kind.Lines(Checks.address))
            },
        ),
        Layer(
            "turn", t("TURN relay", "Trạm chuyển tiếp TURN"),
            t("Goes through a server for video calls.", "Đi vòng qua một máy chủ dành cho gọi video."),
            fields {
                add("servers", t("TURN servers", "Các máy chủ TURN"), turnServers, basic = true, required = true)
                add("timeout", t("Request timeout", "Thời gian chờ trả lời"), Kind.Whole(500L..30_000, "ms"), hint = "5000")
                add("lifetime", t("Lifetime of the relay address", "Thời hạn địa chỉ chuyển tiếp"), Kind.Whole(60L..3600, "s"), hint = "600")
                add("idle", t("Close after idle", "Đóng khi rảnh quá"), Kind.Whole(1L..3600, "s"), hint = "300")
                add("noChannelBind", t("No channels", "Không dùng kênh rút gọn"), Kind.Switch(), t("For servers that refuse them. Costs some data.", "Dành cho máy chủ không cho dùng. Tốn thêm chút dữ liệu."))
            },
        ),
        Layer(
            "realm", t("Realm (behind NAT)", "Realm (máy chủ sau NAT)"),
            t("Finds a server behind NAT through a meeting point.", "Tìm máy chủ nằm sau NAT qua một điểm hẹn."),
            fields {
                add("url", t("Realm address", "Địa chỉ realm"), Kind.Line(), hint = "realm://token@host/name", basic = true, required = true)
                add("stunServers", t("STUN servers", "Máy chủ STUN"), Kind.Lines(), basic = true, required = true)
                add("ipMode", t("Address family", "Loại địa chỉ"), choice("dual", "v4", "v6"))
                add("tlsConfig", t("TLS of the realm server", "TLS của máy chủ realm"), Kind.Raw("{}"))
                add("portMapping", t("Port mapping", "Mở cổng tự động"), Kind.Raw("""{"enabled": true, "timeout": 10, "lifetime": 600}"""))
            },
        ),
    ),
)

/** `finalmask`: disguise below TLS, and tuning of QUIC. */
internal val maskFields = fields {
    add(
        "tcp", t("TCP disguise", "Ngụy trang TCP"), tcpLayers,
        t("The first one is closest to the data. The server needs the same, except for fragment.", "Lớp đầu nằm sát dữ liệu nhất. Máy chủ phải đặt giống vậy, trừ fragment."),
    )
    add("udp", t("UDP disguise", "Ngụy trang UDP"), udpLayers, t("For mKCP, Hysteria and XHTTP over HTTP/3.", "Dành cho mKCP, Hysteria và XHTTP qua HTTP/3."))
    inside("quicParams.") {
        val brutal: (Here) -> Boolean = { (it.scope.text("quicParams.congestion") ?: "brutal").endsWith("brutal") }
        add(
            "congestion", t("QUIC congestion control", "Chống nghẽn QUIC"),
            Kind.Choice(
                listOf(Option(null, t("Default for the transport", "Mặc định theo kiểu truyền tải"))) +
                    listOf("bbr", "reno", "brutal", "force-brutal").map { named(it, it, it) },
            ),
            t("XHTTP uses bbr by default, Hysteria uses brutal.", "XHTTP mặc định dùng bbr, Hysteria dùng brutal."),
        )
        add("bbrProfile", t("BBR profile", "Kiểu BBR"), choice("standard", "conservative", "aggressive"))
        add("brutalUp", t("Upload speed", "Tốc độ tải lên"), Kind.Line(Checks.bandwidthLimit), t("Your real upload speed, such as 20 mbps", "Tốc độ tải lên thật của bạn, ví dụ 20 mbps"), "0", shown = brutal)
        add("brutalDown", t("Download speed", "Tốc độ tải xuống"), Kind.Line(Checks.bandwidthLimit), t("Your real download speed, such as 100 mbps", "Tốc độ tải xuống thật của bạn, ví dụ 100 mbps"), "0", shown = brutal)
        add("brutalDisableLossCompensation", t("No compensation for loss", "Không bù khi mất gói"), Kind.Switch(), shown = brutal)
        add(
            "keepAlivePeriod", t("QUIC keepalive", "Chu kỳ giữ kết nối QUIC"), Kind.Whole(2L..60, "s"),
            t("Larger saves battery, smaller keeps NAT open.", "Lớn thì đỡ pin, nhỏ thì giữ được NAT."), "10 (XHTTP)",
        )
        add("maxIdleTimeout", t("QUIC idle timeout", "Thời gian chờ QUIC"), Kind.Whole(4L..120, "s"))
        add("initStreamReceiveWindow", t("First stream window", "Cửa sổ luồng ban đầu"), Kind.Whole(16384..INT, "B"))
        add("maxStreamReceiveWindow", t("Largest stream window", "Cửa sổ luồng tối đa"), Kind.Whole(16384..INT, "B"))
        add("initConnectionReceiveWindow", t("First connection window", "Cửa sổ kết nối ban đầu"), Kind.Whole(16384..INT, "B"))
        add("maxConnectionReceiveWindow", t("Largest connection window", "Cửa sổ kết nối tối đa"), Kind.Whole(16384..INT, "B"))
        add("disablePathMTUDiscovery", t("No MTU discovery", "Không dò MTU"), Kind.Switch())
        add("disableGSO", t("No UDP batching (GSO)", "Không gộp gói UDP (GSO)"), Kind.Switch(), t("Try it if QUIC fails on this phone.", "Thử bật nếu QUIC không chạy trên máy này."))
        add("disableChromeParrot", t("Do not imitate Chrome", "Không giả làm Chrome"), Kind.Switch())
    }
}
