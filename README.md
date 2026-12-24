# XES2Ray

App proxy VLESS cho Android, viết mới hoàn toàn bằng Kotlin và Rust. App chạy bằng **XES2Ray Core**, lõi riêng viết bằng Rust. [Xray-core](https://github.com/XTLS/Xray-core) nguyên bản, không fork và không vá, cũng có sẵn trong app.

> Dự án chưa phát hành bản chính thức. Cả sáu chế độ dưới đây đã chạy được trên máy ảo Android và đang được thử trên máy thật.

## Sáu chế độ

| Chế độ | Kết nối tới lõi bằng cách nào | Nên dùng khi |
| --- | --- | --- |
| **TPROXY** (mặc định) | Nhân Linux giao thẳng kết nối của app cho lõi, không qua card ảo và không đổi địa chỉ | Hầu hết máy đã root, nhân 3.18 trở lên |
| **REDIRECT + TPROXY** | TCP được đổi đích đến bằng luật `REDIRECT`, phần còn lại dùng TPROXY | TPROXY làm rớt kết nối TCP |
| **TUN** | Gói tin đi qua một card mạng ảo. Xray tự đọc card này, còn với XES2Ray Core thì hev-socks5-tunnel đọc | Nhân không có TPROXY |
| **TUN2SOCKS** | Như TUN, nhưng [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) luôn là chương trình đọc card ảo rồi chuyển cho lõi qua SOCKS5 | Nhân không có TPROXY và hay tải nhiều |
| **BPF2SOCKS** | Chương trình eBPF của [bpf2socks](https://github.com/Asterisk4Magisk/bpf2socks) đổi hướng ngay lúc app mở kết nối | Nhân 5.2 trở lên, hoặc nhân cũ đã được thêm các hook cgroup này |
| **VPN** | `VpnService` của Android, rồi như chế độ TUN | Máy không root |

Năm chế độ đầu cần root bằng Magisk, KernelSU, KernelSU-Next hoặc APatch. Cả sáu chế độ dùng chung một cấu hình, nên đổi qua lại không phải thiết lập lại.

## Hai lõi

**XES2Ray Core** là lõi mặc định. Nó chỉ làm phần việc của một chiếc điện thoại, nên ít tốn RAM và CPU hơn, và ít đánh thức máy hơn. Nó chạy được:

- XHTTP (cả HTTP/3), WebSocket, gRPC, HTTPUpgrade và TCP;
- TLS 1.3 với lời chào giống Chrome, REALITY và XTLS Vision;
- UDP qua XUDP, DNS qua UDP và TCP, có nhớ câu trả lời.

**Xray** chọn được trong **Cài đặt → Lõi**. Máy chủ cần thứ mà XES2Ray Core chưa có thì tự chạy bằng Xray, và trang chính nói rõ vì sao. Đó là mã hóa VLESS, mKCP, Hysteria, các lớp `finalmask`, mux, chuỗi máy chủ, ECH, XHTTP không có TLS và máy chủ DNS kiểu `https://`. Riêng máy chủ chỉ biết TLS 1.2 thì phải đến lúc kết nối mới lộ ra; khi đó app báo lý do và bạn tự chọn Xray.

Mỗi lõi ghi nhật ký vào trang riêng. Nếu XES2Ray Core gặp lỗi, app báo ngay trên trang chính và có nút **Dùng tạm Xray**; app không âm thầm đổi lõi.

## Đặc điểm

- **Đỡ pin:** mọi thứ chạy theo sự kiện. Khi tắt màn hình, app không tự đánh thức máy.
- **Chạy cùng DNS riêng tư của Android,** kể cả khi bạn điền tên nhà cung cấp như `one.one.one.one`. Câu hỏi tên miền vẫn mã hóa và đi qua proxy.
- **Chọn app, chọn mạng:** loại trừ từng app hoặc chỉ cho vài app đi qua proxy; chạy trên mọi mạng, chỉ Wi-Fi hoặc chỉ mạng di động. Các chế độ root còn bỏ qua được từng mạng Wi-Fi theo tên, và cho máy khác dùng chung proxy qua điểm phát sóng và USB.
- **Tùy chỉnh đủ mọi trường của server VLESS**, có giải thích và kiểm lỗi. Bộ test so kết quả kiểm lỗi của app với cả hai lõi.
- **Thử máy chủ có lý do rõ ràng:** đo độ trễ từng máy, chọn máy nhanh nhất, và nói bằng tiếng Việt vì sao một máy không dùng được.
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
| `core/` | Kotlin thuần: đọc và ghi link, mô tả các trường của server, sinh cấu hình Xray |
| `app/` | App Android (Jetpack Compose) |
| `xes2ray-core/` | XES2Ray Core, lõi viết bằng Rust. Nhận cấu hình theo định dạng của Xray |
| `daemon/` | `xes2rayd`, chương trình Rust dẫn kết nối của máy vào lõi. Chạy bằng quyền root, hoặc bằng quyền của app trong chế độ VPN |
| `xray/` | Script build Xray từ mã nguồn gốc |
| `bpf2socks/` | Script build [bpf2socks](https://github.com/Asterisk4Magisk/bpf2socks) từ mã nguồn gốc |
| `hev/` | Script build [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) từ mã nguồn gốc |
| `module/` | Module bật proxy cùng máy |
| `emulator/` | Dùng thử bản phát hành trên máy ảo Android có root, như một người dùng |

## Build

Cần JDK 21, Android SDK 37, Go theo `go.mod` của Xray, Rust theo `rust-toolchain.toml` và NDK ghi trong `versions.env`.

```sh
xray/build.sh host          # hai lõi cho máy tính, dùng khi chạy test
xes2ray-core/build.sh host
./gradlew :core:test -PxrayBin="$PWD/xray/out/host/xray" -PcoreBin="$PWD/xes2ray-core/out/host/xes2ray-core"
xray/build.sh arm64-v8a     # năm chương trình chạy trên điện thoại
xes2ray-core/build.sh arm64-v8a
bpf2socks/build.sh arm64-v8a
hev/build.sh arm64-v8a
daemon/build.sh arm64-v8a
./gradlew :app:assembleRelease
module/build.sh             # đóng gói module
```

Test của daemon dựng một điện thoại giả bằng network namespace: có mạng di động, Wi-Fi, điểm phát sóng, luật định tuyến như của Android và một "Internet" riêng. Daemon, lõi, bpf2socks và hev-socks5-tunnel chạy thật trong đó, mỗi chế độ một điện thoại. Test này cần quyền root và `iptables`, và cần Xray để làm máy chủ. Đặt `PHONE_CORE=xray` để thử với Xray thay cho XES2Ray Core:

```sh
bpf2socks/build.sh host
hev/build.sh host
cd daemon
cargo test --bins
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test --test phone
```

Khi lõi tự báo lỗi (`[Error] mistake:`), dòng `the way there:` chỉ có địa chỉ. `xes2ray-core/where.sh xes2ray-core/out/arm64-v8a/symbols < nhật-ký.txt` đổi chúng thành tên hàm và số dòng.

Workflow `Phones` cài bản do `Build` tạo ra lên các máy ảo Android có Magisk, rồi bấm trên màn hình như người dùng: thêm server bằng link, bật từng chế độ, đổi mạng, cho máy ngủ, cập nhật app, bật DNS riêng tư, cài module.

## Tự cập nhật

Mỗi ngày một lần, GitHub Actions xem [Xray-core](https://github.com/XTLS/Xray-core), [bpf2socks](https://github.com/Asterisk4Magisk/bpf2socks) và [hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) có bản mới không. Nếu có, nó build bản đó, chạy mọi bài thử của `Build` và chỉ đưa vào nhánh `main` khi đạt hết. Không có ai đọc các thay đổi trước đó.

## Phát hành

Đẩy một tag trùng với `versionName`, ví dụ `v1.0.0`. Workflow `Release` build lại từ đầu, kiểm tra chữ ký, rồi đăng APK của từng kiến trúc cùng module kèm mã SHA-256. Workflow cần khóa ký trong hai secret `SIGNING_KEY` và `SIGNING_PASSWORD`.

## Giới hạn đã biết

- Chế độ VPN không chia sẻ được proxy cho máy khác qua điểm phát sóng, vì Android không cho kết nối của chúng vào VPN của app. Chế độ này cũng không biết tên Wi-Fi.
- App tải gói đăng ký và thử máy chủ bằng kết nối thẳng. SIM hết dung lượng thì cần Wi-Fi để cập nhật gói đăng ký.
- Wi-Fi có trang đăng nhập: hãy đăng nhập trước. Android tự kiểm tra Wi-Fi bằng kết nối thẳng, nên trang đó vẫn hiện ra được.
- Từ Android 17, app chỉ kết nối được tới server nằm trong mạng nội bộ khi có thêm quyền. Server trên Internet không bị ảnh hưởng.
- Khi dùng Xray trong chế độ BPF2SOCKS hoặc VPN, app mất khoảng 3 giây để chuyển từ QUIC bị chặn sang TCP. XES2Ray Core báo cho app ngay trong mọi chế độ.
- Vài ROM của OPPO, OnePlus và realme tự chặn mạng của app Google bằng luật riêng. Proxy không gỡ được luật đó.

## Giấy phép

[GPL-3.0](LICENSE). Xray-core dùng giấy phép [MPL-2.0](https://github.com/XTLS/Xray-core/blob/main/LICENSE), bpf2socks dùng [GPL-3.0](https://github.com/Asterisk4Magisk/bpf2socks/blob/main/LICENSE), hev-socks5-tunnel dùng [MIT](https://github.com/heiher/hev-socks5-tunnel/blob/main/License). Toàn văn giấy phép của mọi thành phần có trong app: **Cài đặt → Giới thiệu → Toàn văn giấy phép**.
