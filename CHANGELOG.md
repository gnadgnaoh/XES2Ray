# Thay đổi

## 0.2.0

- Thêm ba chế độ root: **REDIRECT + TPROXY**, **TUN** và **TUN2SOCKS**. App giờ có đủ sáu chế độ.
- Bật lại proxy ngay khi máy khởi động, không chờ mở khóa. Có thêm module Magisk, KernelSU và APatch cho những ROM không cho app tự khởi chạy; nút Hành động của module dùng để bật hoặc tắt proxy.
- Chọn những mạng Wi-Fi không dùng proxy (các chế độ root).
- Sao lưu và khôi phục máy chủ cùng cài đặt.
- Nút dùng máy chủ nhanh nhất: thử tất cả rồi chọn.
- Nhân của máy không chạy được chế độ đang chọn thì app tự đổi sang chế độ đơn giản hơn và nói rõ lý do.
- Trang Giới thiệu kiểm tra được bản mới, và có toàn văn giấy phép của mọi thành phần.
- Báo cáo lỗi luôn có phần nhật ký của Android, kể cả trên máy trước đây bị hết thời gian chờ.
- Sửa lỗi vài gói tin đóng kết nối đi thẳng ra mạng bằng IPv6 thay vì quay về Xray.
- Sửa DNS riêng tư có lúc không tìm được tên nào trong khoảng một phút sau khi bật proxy hoặc đổi mạng.
- Báo cáo lỗi không còn chứa UUID trong link máy chủ mà Android tự ghi vào nhật ký (Android 12 trở xuống).
- Thử máy chủ: báo đúng khi máy chủ DNS của mạng không trả lời, và không báo hỏng chỉ vì mất một gói tin DNS.

## 0.1.3

- Sửa DNS riêng tư báo "không có kết nối" trên SIM không còn dung lượng.
- Sửa chế độ VPN bật tắt liên tục khi chỉ dùng cho mạng di động.
