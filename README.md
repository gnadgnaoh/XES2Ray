# XES2Ray

App Xray cho Android, viết mới hoàn toàn bằng Kotlin và Rust. App chạy [Xray-core](https://github.com/XTLS/Xray-core) nguyên bản, không fork và không vá.

> Dự án đang được viết, chưa có bản nào dùng được.

## Mục tiêu

- **Root TPROXY** (mặc định): nhân Linux chuyển thẳng kết nối của app cho Xray, không qua TUN và không cần đổi địa chỉ. Dùng được trên nhân 3.18 trở lên với Magisk, KernelSU, KernelSU-Next và APatch.
- **Root BPF2SOCKS:** chương trình eBPF của [bpf2socks](https://github.com/Asterisk4Magisk/bpf2socks) đổi hướng kết nối ngay lúc app mở nó, rồi chuyển cho Xray qua SOCKS5. Cần nhân 5.2 trở lên, hoặc nhân cũ hơn đã được thêm các hook cgroup này.
- **Chế độ VPN** cho máy không root.
- **Đỡ pin:** mọi thứ chạy theo sự kiện. Khi tắt màn hình, app không tự đánh thức máy.
- **Tùy chỉnh đủ mọi trường của server VLESS**, có giải thích và kiểm lỗi. Bộ test so kết quả kiểm lỗi của app với Xray thật.
- Android 8.0 trở lên, đủ 4 kiến trúc: `arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`.

## Cấu trúc

| Thư mục | Nội dung |
| --- | --- |
| `core/` | Kotlin thuần: đọc và ghi link, mô tả các trường của server, sinh cấu hình Xray |
| `app/` | App Android (Jetpack Compose) |
| `daemon/` | `xes2rayd`, chương trình Rust chạy bằng quyền root |
| `module/` | Module Magisk, KernelSU và APatch, chỉ để tự chạy khi mở máy |
| `xray/` | Script build Xray từ mã nguồn gốc |
| `bpf2socks/` | Script build [bpf2socks](https://github.com/Asterisk4Magisk/bpf2socks) từ mã nguồn gốc |

## Build

Cần JDK 21, Android SDK 37, Go theo `go.mod` của Xray, Rust theo `daemon/rust-toolchain.toml` và NDK ghi trong `versions.env`.

```sh
xray/build.sh host          # Xray cho máy tính, dùng khi chạy test
./gradlew :core:test -PxrayBin="$PWD/xray/out/host/xray"
xray/build.sh arm64-v8a     # ba chương trình chạy trên điện thoại
bpf2socks/build.sh arm64-v8a
daemon/build.sh arm64-v8a
./gradlew :app:assembleRelease
```

Test của daemon dựng một điện thoại giả bằng network namespace: có mạng di động, Wi-Fi, điểm phát sóng, luật định tuyến như của Android và một "Internet" riêng. Daemon, Xray và bpf2socks chạy thật trong đó, mỗi chế độ một điện thoại. Test này cần quyền root và `iptables`:

```sh
bpf2socks/build.sh host
cd daemon
cargo test --bins
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test --test phone
```

## Giấy phép

[GPL-3.0](LICENSE). Xray-core dùng giấy phép [MPL-2.0](https://github.com/XTLS/Xray-core/blob/main/LICENSE), bpf2socks dùng [GPL-3.0](https://github.com/Asterisk4Magisk/bpf2socks/blob/main/LICENSE).
