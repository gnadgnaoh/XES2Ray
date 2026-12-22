# XES2Ray

App Xray cho Android, viết mới hoàn toàn bằng Kotlin và Rust. App chạy [Xray-core](https://github.com/XTLS/Xray-core) nguyên bản, không fork và không vá.

> Dự án đang được viết, chưa có bản nào dùng được.

## Mục tiêu

- **Root TPROXY:** nhân Linux chuyển thẳng kết nối của app cho Xray, không qua TUN và không cần đổi địa chỉ. Dùng được trên nhân 3.18 trở lên với Magisk, KernelSU, KernelSU-Next và APatch.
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

## Build

Cần JDK 21, Android SDK 37, Go theo `go.mod` của Xray và NDK ghi trong `versions.env`.

```sh
xray/build.sh host          # Xray cho máy tính, dùng khi chạy test
./gradlew :core:test -PxrayBin="$PWD/xray/out/host/xray"
xray/build.sh arm64-v8a     # Xray cho điện thoại
./gradlew :app:assembleRelease
```

## Giấy phép

[GPL-3.0](LICENSE). Xray-core dùng giấy phép [MPL-2.0](https://github.com/XTLS/Xray-core/blob/main/LICENSE).
