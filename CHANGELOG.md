# Thay đổi

## 0.3.0

- **XES2Ray Core:** lõi mới, viết riêng cho điện thoại bằng Rust, giờ là lõi mặc định của cả sáu chế độ và của mục Thử máy chủ. Nó ít tốn RAM và CPU hơn, và ít đánh thức máy hơn. Xray vẫn chọn được trong Cài đặt → Lõi.
- Máy chủ cần thứ mà lõi mới chưa có thì tự chạy bằng Xray. Trang chính nói rõ đang dùng lõi nào và vì sao.
- Lõi có trang nhật ký riêng. Khi lõi gặp lỗi, trang chính báo ngay và có nút Dùng tạm Xray.
- QUIC bị chặn thì app biết sau vài chục mili giây và chuyển sang TCP, thay vì đợi 3 đến 4 giây. Đúng cho mọi chế độ, kể cả BPF2SOCKS và VPN.
- Kết nối chết được nhận ra nhanh hơn nhiều sau khi máy ngủ, đổi mạng hoặc máy chủ khởi động lại; những gì chưa kịp gửi đi được gửi lại trên kết nối mới.
- Khi hai app lần lượt dùng cùng một cổng UDP, gói tin của app sau không còn đi theo đường của app trước.
- Máy chủ bật Sniffing kèm Route Only chạy đúng với DNS riêng tư.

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
