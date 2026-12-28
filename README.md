# XES2Ray

App proxy VLESS cho Android, viết mới hoàn toàn bằng Kotlin và Rust. App chạy bằng **XES2Ray Core**, lõi riêng viết bằng Rust, nói chuyện được với máy chủ [Xray-core](https://github.com/XTLS/Xray-core) nguyên bản.

**[Tải bản mới nhất](https://github.com/gnadgnaoh/XES2Ray/releases/latest)** · [Có gì thay đổi](CHANGELOG.md)

Hầu hết điện thoại dùng tệp `arm64-v8a`. Không rõ máy thuộc loại nào thì dùng `universal`.

## Năm chế độ

| Chế độ | Kết nối tới lõi bằng cách nào | Nên dùng khi |
| --- | --- | --- |
| **TPROXY** (mặc định) | Nhân Linux giao thẳng kết nối của app cho lõi, không qua card ảo và không đổi địa chỉ | Hầu hết máy đã root, nhân 3.18 trở lên |
| **REDIRECT + TPROXY** | TCP được đổi đích đến bằng luật `REDIRECT`, phần còn lại dùng TPROXY | TPROXY làm rớt kết nối TCP |
| **TUN** | Gói tin đi qua một card mạng ảo, lõi tự đọc từng gói ở đó | Nhân không có TPROXY |
| **BPF2SOCKS** | Chương trình eBPF của [bpf2socks](https://github.com/Asterisk4Magisk/bpf2socks) đổi hướng ngay lúc app mở kết nối | Nhân 5.2 trở lên, hoặc nhân cũ đã được thêm các hook cgroup này |
| **VPN** | `VpnService` của Android, rồi như chế độ TUN | Máy không root |

Bốn chế độ đầu cần root bằng Magisk, KernelSU, KernelSU-Next hoặc APatch. Cả năm chế độ dùng chung một cấu hình, nên đổi qua lại không phải thiết lập lại.

## XES2Ray Core

Lõi này viết mới từ đầu và chỉ làm phần việc của một chiếc điện thoại, nên ít tốn RAM và CPU hơn, và ít đánh thức máy hơn. Nó dùng được mọi thứ mà trình sửa máy chủ của app có:

- **Đường truyền:** TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP (qua HTTP/1.1, HTTP/2 và HTTP/3, đủ các kiểu, kể cả đường tải xuống riêng), mKCP và Hysteria.
- **Bảo mật:** TLS 1.3 và 1.2 với lời chào giống trình duyệt thật, ECH, chứng chỉ gốc riêng, REALITY (kể cả ML-DSA-65), XTLS Vision và mã hóa VLESS `mlkem768x25519plus`.
- **Ngụy trang và tắc nghẽn:** các lớp `finalmask` cho TCP và UDP (`fragment`, `sudoku`, `header-custom`, `salamander`, `noise`, nhảy cổng…), fake SNI cho TLS (`fakehello`) và QUIC (`fakequic`), BBR, Reno và Brutal.
- **Còn lại:** mux và XUDP, máy chủ nối qua máy chủ khác, máy chủ ghi trong bản ghi DNS SRV hoặc TXT, DNS qua UDP, TCP và HTTPS, có nhớ câu trả lời.

Hai cách làm fake SNI cho TLS được viết mới, dựa trên ý tưởng công khai của người khác: gói sai số thứ tự của [zapret](https://github.com/bol-van/zapret), gói hết hạn giữa đường rồi gửi lại nội dung thật của [ByeDPI](https://github.com/hufrea/byedpi) và patterniha.

Vài thứ rất hiếm gặp của Xray không có trong lõi: XDRIVE, ngụy trang Minecraft, đường hầm qua DNS và ICMP, TURN, `realm`, script Lua, giao thức khác VLESS. Máy chủ dùng những thứ đó sẽ được báo rõ khi thêm hoặc khi thử.

Lõi ghi nhật ký vào trang riêng. Nếu nó gặp lỗi, app báo ngay trên trang chính và không giấu đi.

Trong app không có Xray. Dự án chỉ dùng Xray làm máy chủ cho các bài thử, để chắc chắn lõi nói chuyện được với máy chủ thật.

## Đặc điểm

- **Đỡ pin:** mọi thứ chạy theo sự kiện. Khi tắt màn hình, app không tự đánh thức máy.
- **Chạy cùng DNS riêng tư của Android,** kể cả khi bạn điền tên nhà cung cấp như `one.one.one.one`. Câu hỏi tên miền vẫn mã hóa và đi qua proxy.
- **Chọn app, chọn mạng:** loại trừ từng app hoặc chỉ cho vài app đi qua proxy; chạy trên mọi mạng, chỉ Wi-Fi hoặc chỉ mạng di động. Các chế độ root còn bỏ qua được từng mạng Wi-Fi theo tên, và cho máy khác dùng chung proxy qua điểm phát sóng và USB.
- **Tùy chỉnh mọi trường của server VLESS** mà lõi hiểu, có giải thích và kiểm lỗi. Bộ test đối chiếu từng trường với lõi, và báo khi Xray có thêm trường mới.
- **Thử máy chủ có lý do rõ ràng:** đo độ trễ từng máy, chọn máy nhanh nhất, và nói bằng tiếng Việt vì sao một máy không dùng được.
- **Tự chuyển máy chủ** (tùy chọn, mặc định tắt): máy chủ đang dùng không trả lời thì lõi dùng tạm máy kế tiếp còn chạy được, rồi tự quay về khi máy đầu chạy lại. Lõi chỉ hỏi thăm khi có kết nối bị treo, nên không tốn pin và data cho việc thăm dò định kỳ. App nhớ máy nào chạy được ở mạng nào.
- **Theo từng mạng:** mỗi SIM một máy chủ, đổi SIM là app tự đổi máy chủ. Các chế độ root còn chọn được theo tên Wi-Fi. Mặc định trên mạng đã gán, máy chủ lỗi thì app mất mạng chứ không đi thẳng, để không tốn tiền data.
- **Chạy cùng VPN khác** ở các chế độ root, kể cả WireGuard chạy trong nhân: cho VPN đi qua XES2Ray, nhường VPN, hoặc để XES2Ray đi trước.
- **Sao lưu và khôi phục** máy chủ cùng cài đặt bằng một tệp.
- Android 8.0 trở lên, đủ 4 kiến trúc: `arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`.

## Module

App tự bật lại proxy sau khi khởi động, kể cả lúc máy chưa mở khóa. Một số ROM (HyperOS, MIUI, ColorOS…) không cho app tự khởi chạy; khi đó hãy cài thêm module cho Magisk, KernelSU hoặc APatch. Module chỉ gọi chương trình có sẵn trong app, không sửa hệ thống, và cần bật mục **Tự bật khi khởi động** trong app.

Nút **Hành động** (Action) của module dùng để bật hoặc tắt proxy. Tasker, MacroDroid và các app tương tự có thể chạy cùng lệnh đó bằng root:

```sh
sh /data/adb/modules/xes2ray/action.sh          # bật nếu đang tắt, tắt nếu đang bật
sh /data/adb/modules/xes2ray/action.sh start    # hoặc stop
```

## Cấu trúc

| Thư mục | Nội dung |
| --- | --- |
| `core/` | Kotlin thuần: đọc và ghi link, mô tả các trường của server, sinh cấu hình cho lõi |
| `app/` | App Android (Jetpack Compose) |
| `xes2ray-core/` | XES2Ray Core, lõi viết bằng Rust. Nhận cấu hình theo định dạng của Xray |
| `daemon/` | `xes2rayd`, chương trình Rust dẫn kết nối của máy vào lõi. Chạy bằng quyền root, hoặc bằng quyền của app trong chế độ VPN |
| `xray/` | Script build Xray từ mã nguồn gốc, làm máy chủ cho các bài thử |
| `bpf2socks/` | Script build [bpf2socks](https://github.com/Asterisk4Magisk/bpf2socks) từ mã nguồn gốc |
| `module/` | Module bật proxy cùng máy |
| `emulator/` | Dùng thử bản phát hành trên máy ảo Android có root, như một người dùng |

## Build

Cần JDK 21, Android SDK 37, Rust theo `rust-toolchain.toml` và NDK ghi trong `versions.env`. Các bài thử cần thêm Go theo `go.mod` của Xray.

```sh
xray/build.sh               # máy chủ và lõi cho máy tính, dùng khi chạy test
xes2ray-core/build.sh host
./gradlew :core:test -PxrayBin="$PWD/xray/out/host/xray" -PcoreBin="$PWD/xes2ray-core/out/host/xes2ray-core"
xes2ray-core/build.sh arm64-v8a     # ba chương trình chạy trên điện thoại
bpf2socks/build.sh arm64-v8a
daemon/build.sh arm64-v8a
./gradlew :app:assembleRelease
module/build.sh             # đóng gói module
```

Test của daemon dựng một điện thoại giả bằng network namespace: có mạng di động, Wi-Fi, điểm phát sóng, luật định tuyến như của Android và một "Internet" riêng. Daemon, lõi và bpf2socks chạy thật trong đó, mỗi chế độ một điện thoại. Test này cần quyền root và `iptables`, và cần Xray để làm máy chủ:

```sh
bpf2socks/build.sh host
cd daemon
cargo test --bins
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test --test phone
```

Khi lõi tự báo lỗi (`[Error] mistake:`), dòng `the way there:` chỉ có địa chỉ. `xes2ray-core/where.sh xes2ray-core/out/arm64-v8a/symbols < nhật-ký.txt` đổi chúng thành tên hàm và số dòng.

Workflow `Phones` cài bản do `Build` tạo ra lên các máy ảo Android có Magisk, rồi bấm trên màn hình như người dùng: thêm server bằng link, bật từng chế độ, đổi mạng, cho máy ngủ, cập nhật app, bật DNS riêng tư, cài module.

Workflow `Profile` ghi lại những lớp và hàm mà app dùng tới, trên một máy ảo Android. Hai tệp nó tạo ra nằm ở `app/src/main/baselineProfiles/`: nhờ chúng, Android biên dịch trước phần hay dùng và R8 xếp phần cần khi mở app vào cùng một chỗ.

## Tự cập nhật

Mỗi ngày một lần, GitHub Actions xem [Xray-core](https://github.com/XTLS/Xray-core) và [bpf2socks](https://github.com/Asterisk4Magisk/bpf2socks) có bản mới không. Nếu có, nó build bản đó, chạy mọi bài thử của `Build` và chỉ đưa vào nhánh `main` khi đạt hết. Không có ai đọc các thay đổi trước đó. Xray không nằm trong app; theo bản mới của nó để biết lõi vẫn nói chuyện được với máy chủ mới nhất.

## Phát hành

Đổi `versionName` và `versionCode` trong `app/build.gradle.kts`, viết mục cùng tên trong `CHANGELOG.md`, rồi vào trang Actions → `Release` → `Run workflow`. Workflow kiểm tra khóa ký, build và thử lại từ đầu, rồi đăng APK của từng kiến trúc cùng module kèm mã SHA-256. Nó cần hai secret: `SIGNING_KEY` là tệp `.p12` ở dạng base64, `SIGNING_PASSWORD` là mật khẩu của tệp đó.

Muốn đăng bằng tay thì tải `packages-…` trong kết quả của `Build`, giải nén vào thư mục này, ký từng APK bằng `apksigner`, rồi chạy `./release.sh`. Các tệp cần đăng nằm trong `release/`.

## Giới hạn đã biết

- Chế độ VPN không chia sẻ được proxy cho máy khác qua điểm phát sóng, vì Android không cho kết nối của chúng vào VPN của app. Chế độ này cũng không biết tên Wi-Fi.
- Khi có VPN khác, cách "VPN đi qua XES2Ray" cần máy chủ cho UDP đi qua, và chậm hơn vì mã hóa hai lần. BPF2SOCKS luôn đi trước VPN và không thấy gói tin của WireGuard trong nhân, nên không chọn cách được và WireGuard đó đi thẳng. App VPN đã nối từ trước khi BPF2SOCKS chạy cũng đi thẳng tới lần nối sau, vì BPF2SOCKS chỉ đổi hướng lúc app mở kết nối.
- App tải gói đăng ký và thử máy chủ bằng kết nối thẳng. SIM hết dung lượng thì cần Wi-Fi để cập nhật gói đăng ký.
- Wi-Fi có trang đăng nhập: hãy đăng nhập trước. Android tự kiểm tra Wi-Fi bằng kết nối thẳng, nên trang đó vẫn hiện ra được.
- Từ Android 17, muốn dùng máy chủ nằm trong mạng nội bộ thì phải cho app quyền “Thiết bị ở gần”. App tự hỏi khi cần. Ở các chế độ dùng root, chỉ nút Thử cần quyền này.
- Vài ROM của OPPO, OnePlus và realme tự chặn mạng của app Google bằng luật riêng. Proxy không gỡ được luật đó.

## Giấy phép

[GPL-3.0](LICENSE). bpf2socks cũng dùng [GPL-3.0](https://github.com/Asterisk4Magisk/bpf2socks/blob/main/LICENSE). Toàn văn giấy phép của mọi thành phần có trong app: **Cài đặt → Giới thiệu → Toàn văn giấy phép**.
