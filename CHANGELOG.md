# Thay đổi

## 1.2.4

- **Thông báo qua proxy:** thông báo qua proxy không còn bị trễ do máy chủ cắt kết nối im lặng.
- **Tối ưu lõi, chống DPI và độ ổn định (audit):** bổ sung TUN RX GSO/GRO, HTTP/2 preface theo trình duyệt, kiểu fake SNI `datanoack`, sửa dải bit `CONNMARK` và quyền `AID_DNS` cho DoH3 trên Android mới, tránh deadlock pipe/race condition trong daemon và ứng dụng.

## 1.2.3

- **Bật máy lên mà proxy chưa chạy được ngay:** app giờ vẫn coi là đang bật và tự thử lại. Trước đây app coi như đã tắt. Nếu bạn chọn chặn mạng khi không có proxy thì mạng vẫn bị chặn cho tới lúc chạy lại, không đi thẳng nữa. App bạn cho đi thẳng thì vẫn đi thẳng.
- **Máy chủ theo SIM lúc vừa bật máy:** Android chưa kịp cho biết đang dùng SIM nào thì app tự hỏi lại, trước đây app có thể dùng nhầm máy chủ thường. Nếu SIM có bật "Chỉ đi qua máy chủ này", mạng chờ tới khi biết chắc SIM, và trang chính nói rõ là đang chờ.
- **Android trả lời chậm:** app không còn đứng chờ, nên bật, tắt và đổi mạng vẫn nhanh.
- **Hotspot khi có VPN khác:** máy bắt hotspot không còn mất mạng ở các chế độ root khi điện thoại đang bật thêm một app VPN.
- **Đổi mạng khi hai mạng dùng chung một máy chủ:** kết nối của mạng cũ được đóng ngay, không còn treo.
- **Fake SNI hết hạn giữa đường:** nếu số chặng đặt quá xa nên gói giả tới tận máy chủ, app nhận ra ngay và tự tìm số chặng đúng. Trước đây với máy chủ ở gần, app cứ lỗi mãi và không có mạng.
- **Fake SNI bằng số xác nhận sai (root):** dùng được trên kernel cũ như 4.14. Trước đây kiểu này luôn lỗi trên các máy đó.
- **Fake SNI trên kernel bỏ qua tùy chọn TCP:** một số kernel tự biên dịch không cho app đặt tùy chọn TCP, nên chỉ kiểu hết hạn giữa đường và các kiểu của QUIC chạy được. Nhật ký giờ nói rõ lý do.
- **Tốn ít pin hơn khi có VPN khác:** app không còn dò lại mọi tiến trình mỗi lần mạng thay đổi.

## 1.2.2

- **Gỡ app làm máy khởi động lại giao diện, trên Android 17 có root:** XES2Ray thêm một dòng vào bảng quyền mạng của Android để lõi nói chuyện được với máy ở gần. Android không biết dòng đó, nên khi gỡ bất kỳ app nào thì hệ thống bị sập. App giờ không thêm dòng nào nữa, và tự xóa dòng mà bản cũ để lại khi bạn bật proxy.

## 1.2.1

- **Biểu tượng đổi màu theo hệ thống:** nền biểu tượng ứng dụng trên Android 12+ tự đồng bộ theo màu giao diện máy (Material You).
- **Nút bật/tắt trang chính:** dùng biểu tượng XES2Ray theo màu Material 3 đồng bộ với XESPosed.

## 1.2.0

- **Chạy cùng app VPN khác, ở các chế độ root:** có ba cách trong Cài đặt → Khi có VPN khác. "VPN đi qua XES2Ray" (mặc định): app dùng VPN, còn VPN nối tới máy chủ của nó qua XES2Ray. "Nhường VPN": app dùng VPN, VPN đi thẳng. "XES2Ray trước": app dùng XES2Ray, chỉ app bạn cho đi thẳng mới dùng VPN. Dùng được cả với WireGuard chạy trong nhân. Trang chính báo khi có VPN khác, và nói rõ khi VPN đang đi thẳng vì app tạm nghỉ ở mạng này.
- **Theo từng mạng khi có VPN khác:** app nhận ra SIM hoặc Wi-Fi thật nằm dưới VPN. "Chỉ đi qua máy chủ này" cũng chặn không cho VPN đi thẳng.
- **Đổi cài đặt lúc app đang tạm nghỉ:** kết nối đã có từ trước lúc nghỉ giờ cũng theo cài đặt mới khi app chạy lại. Trước đây nó có thể vẫn đi đường cũ.

## 1.1.0

- **Theo từng mạng:** chọn máy chủ riêng cho từng SIM, ở cả chế độ VPN lẫn root, và cho từng Wi-Fi ở chế độ root (Cài đặt → Theo từng mạng). Đổi SIM là app tự đổi máy chủ. Mục "Chỉ đi qua máy chủ này" bật sẵn: máy chủ lỗi thì app mất mạng, không đi thẳng và không chuyển sang máy khác. App và quy tắc bạn đã cho đi thẳng thì vẫn đi thẳng.
- **Fake SNI cho TLS:** với TLS và REALITY qua TCP (kể cả XHTTP qua HTTP/2), có thể cho nhà mạng thấy một lời chào mang tên trang khác trước lời chào thật (mục Ngụy trang TCP, `fakehello`). Chỉ cần nhập SNI giả, mặc định app gửi một gói hết hạn giữa đường, không cần root. Khi có root còn chọn được sai số thứ tự, dấu thời gian cũ, chữ ký MD5, số xác nhận sai và sai checksum. Máy chủ không phải đổi gì. Bạn chọn cách nào thì app chỉ dùng cách đó. Nếu không gửi được SNI giả, app không gửi SNI thật mà báo lỗi và ghi lý do vào nhật ký.
- **Đọc link có `spoof`:** link có `spoof`, `spoofMethod`, `spoofCount`, `spoofTTL` của các app khác được đổi sang `fakehello`, hoặc `fakequic` nếu là HTTP/3.
- **Fake SNI cho QUIC:** với XHTTP qua HTTP/3 và Hysteria, có thể mở đầu mỗi kết nối bằng một gói QUIC mang tên trang khác (mục Ngụy trang UDP, `fakequic`). Có ba cách: gói giả tới tận máy chủ, gói giả hết hạn giữa đường, và gói giả sai checksum (cần root). Mặc định là gói hết hạn giữa đường. Bạn chọn cách nào thì app chỉ dùng cách đó. Máy chủ không phải sửa gì.

**Chọn tệp nào:** hầu hết điện thoại dùng `arm64-v8a`. Không rõ máy thuộc loại nào thì dùng `universal`. Module chỉ cần khi máy không cho app tự bật cùng máy.

## 1.0.0

Bản chính thức đầu tiên.

- App chạy bằng **XES2Ray Core**, lõi riêng viết mới bằng Rust, và nói chuyện được với máy chủ Xray nguyên bản. Trong gói cài không có Xray.
- Có năm chế độ: TPROXY, REDIRECT + TPROXY, TUN và BPF2SOCKS cho máy đã root, VPN cho máy không root.
- **DNS riêng tư của Android, trên máy dùng nhân 4.9 đến 5.15:** sau khi bật proxy hoặc đổi mạng, có lúc tên miền tìm được rồi lại mất tới một phút. Đó là do app bỏ sót những lần Android đã thử từ khi chưa có proxy. Giờ app chấm dứt hết những lần thử đó.
- **DNS riêng tư lúc đổi mạng:** có lúc phải chờ tới nửa phút mới tìm được tên miền, vì Android bỏ qua yêu cầu kiểm tra lại mạng của app. Giờ yêu cầu đó luôn được nhận, nên chỉ mất vài giây.
- **DNS riêng tư không bị kẹt ở "tắt":** khi cần Android dò lại nhà cung cấp, app tắt DNS riêng tư một hai giây rồi bật lại. Nếu máy sập nguồn đúng lúc đó, lần chạy sau app tự bật lại theo đúng cài đặt của bạn.
- **Dữ liệu di động mất rồi nối lại:** nếu nhà mạng cấp đúng địa chỉ cũ, kết nối mới có thể kẹt tới 17 giây ở đường nối đã chết cùng mạng cũ. Giờ app bỏ những đường nối đó ngay khi có mạng lại.
- **Cuộc gọi và tin nhắn hình qua 4G:** bật proxy hay đổi mạng đúng lúc máy đang mở kết nối riêng tới nhà mạng không còn làm nó phải kết nối lại.
- **BPF2SOCKS:** một địa chỉ IPv6 tạm hết hạn không còn làm đứt kết nối của mọi app.
- **Máy chủ đặt trong nhà, từ Android 17:** nút Thử và chế độ VPN giờ xin quyền vào mạng nội bộ. Trước đây Android lặng lẽ chặn, còn app chỉ báo là máy chủ không trả lời.
- **TUN và VPN:** sửa một lỗi hiếm khiến app phải chờ tới một phút mới biết kết nối đã kết thúc, nếu nó ngừng đọc đúng lúc bộ đệm vừa đầy.
- **VPN:** khi nhiều kết nối cùng tải lên hết tốc lực, app khác không còn phải chờ 1–2 giây mới mở được kết nối, và tải lên cũng nhanh hơn.
- **Android 8:** sau khi bật proxy, Android xem lại mạng ngay, thay vì có thể báo "không có Internet" thêm vài phút.
- **Máy cũ dùng nhân Linux 4.4:** IPv6 giờ đi được qua TPROXY và REDIRECT. Chọn BPF2SOCKS thì app tự chuyển sang TPROXY vì nhân này không chạy được nó, thay vì báo lỗi rồi dừng.
- **Máy dùng nhân cũ hơn 4.9:** mỗi lần đổi mạng không còn để lại thêm một luật định tuyến thừa, và IPv6 vẫn chạy sau khi đổi từ TUN sang chế độ khác. Máy nào không dùng được IPv6 ở một chế độ thì khi đổi chế độ, IPv6 được thử lại.
- **Tự chuyển máy chủ:** đang chạy bằng máy chủ dự phòng mà đổi một cài đặt thì app giữ luôn máy chủ đó, không quay lại máy chủ đang hỏng rồi mất vài giây mới chuyển tiếp. Trên máy dùng nhân cũ, lúc đổi mạng cũng vậy.
- Bật proxy lúc máy đang rất bận (ví dụ vừa khởi động xong) không còn bị coi nhầm là "nhân không dùng được chế độ này" rồi tự đổi chế độ hoặc tắt IPv6.

**Chọn tệp nào:** hầu hết điện thoại dùng `arm64-v8a`. Không rõ máy thuộc loại nào thì dùng `universal`. Module chỉ cần khi máy không cho app tự bật cùng máy.

## 0.6.0

- **Chế độ TUN và VPN nhẹ hơn:** lõi tự đọc từng gói tin từ card mạng ảo. Chương trình đứng giữa (hev-socks5-tunnel) không còn trong gói cài.
- **Máy chủ khởi động lại giữa lúc đang kết nối:** app không còn phải chờ khoảng 4 giây ở một kết nối kẹt trong khi kết nối khác đã sẵn sàng.
- **Mạng hay rớt gói:** khi gói xin kết nối tới máy chủ bị mất, lõi thử lại sau 0,3 giây thay vì 1 giây.
- **Hotspot ở chế độ TUN:** khi Wi-Fi rớt nhiều gói cùng lúc, lõi gửi bù tất cả ngay, không phải lần lượt từng gói.
- Máy chủ dùng `fragment`: sửa một lỗi rất hiếm làm kết nối đứng im khi máy chủ trả lời quá nhanh.

## 0.5.0

- **Trong app không còn Xray.** Mọi kết nối chạy bằng XES2Ray Core, và mục Cài đặt → Lõi không còn nữa. Gói cài cho `arm64-v8a` từ 17 MB còn 4 MB.
- Chế độ **TUN2SOCKS** gộp vào **TUN**: từ 0.4.0 hai chế độ này chạy giống hệt nhau. Ai đang chọn TUN2SOCKS thì app tự đổi sang TUN.

## 0.4.3

- **Hotspot ở chế độ TUN:** khi hotspot dùng một mạng khác với mạng của điện thoại, ví dụ nhà mạng bắt dùng APN riêng, tên miền mà máy bắt hotspot hỏi không còn đi thẳng ra ngoài.
- **Tải lên qua CDN:** khi có nhiều dữ liệu đang tải lên cùng lúc mà CDN đóng đúng kết nối đó, một số lượt tải lên vẫn bị đứt giữa chừng. Lõi giờ luôn giữ lại phần chưa được xác nhận để gửi lại.

## 0.4.2

- **Hotspot trên Android 17:** Android chặn lõi trả lời những máy ở gần, nên máy bắt hotspot không có mạng ở chế độ TPROXY và REDIRECT, và máy chủ đặt trong nhà cũng không nối tới được. Khi có root, app giờ tự cấp quyền đó cho lõi.
- **Thông báo đi thẳng:** mạng nào không cho kết nối nhận thông báo của Google đi thẳng, ví dụ SIM không có data, thì nó tự đi qua máy chủ.
- Dữ liệu mà modem Qualcomm gửi nhờ Wi-Fi của máy không còn bị coi là của máy bắt hotspot.

## 0.4.1

- App mở nhanh hơn: gói cài cho Android biết trước những phần cần khi mở app, và xếp chúng cạnh nhau.
- Khi CDN hoặc máy chủ đóng một kết nối đang dùng, những gì nó báo là chưa xem được nói lại trên kết nối mới, nên tải lên không còn bị đứt giữa chừng.
- Máy chủ chỉ nhận vài yêu cầu cùng lúc không còn làm kết nối phải chờ mãi.
- Trang web dùng ECH chỉ lộ tên chung `cloudflare-ech.com`, và đồ dùng thông minh của Xiaomi dùng tên không có thật. Khi không dùng DNS riêng tư, lõi giờ giữ đúng địa chỉ mà app đã chọn cho chúng.
- Sửa lỗi lõi vấp khi một kết nối có lớp ngụy trang TCP bị ngắt lúc còn dữ liệu chưa gửi.

## 0.4.0

- **Mọi thứ chạy bằng XES2Ray Core.** App không còn tự chuyển sang Xray. Xray chỉ còn là đường lùi trong Cài đặt → Lõi, và sẽ được bỏ khi lõi mới đã ổn định trên máy thật.
- **Tự chuyển máy chủ:** khi máy chủ đang chọn không trả lời, app dùng tạm máy kế tiếp trong danh sách còn chạy được, rồi tự quay về khi máy đầu chạy lại. App đang chờ mà chưa nhận được gì thì được chuyển theo, không phải kết nối lại. Mặc định tắt, vì máy khác có thể bị tính cước data; bật trong Cài đặt → Tự chuyển máy chủ. Máy nào không được dùng thay thì tắt trong trang sửa máy đó.
- App nhớ máy chủ nào chạy được ở mạng nào, nên đổi giữa Wi-Fi và 4G không phải dò lại.
- Sửa, thêm hoặc xóa một máy chủ không còn làm ngắt kết nối đang đi qua những máy chủ khác.
- Lõi dùng được thêm: mKCP, Hysteria (kể cả Brutal), mã hóa VLESS, ECH, TLS 1.2, chứng chỉ gốc riêng, REALITY với ML-DSA-65, lời chào giống mọi trình duyệt, mux, máy chủ nối qua máy chủ khác, XHTTP không có TLS và đường tải xuống riêng, header HTTP của TCP, các lớp ngụy trang cho TCP và UDP kể cả nhảy cổng, máy chủ ghi trong bản ghi DNS SRV hoặc TXT, DNS qua HTTPS.
- Trình sửa máy chủ bỏ những thứ rất hiếm mà lõi không làm: XDRIVE, ngụy trang Minecraft, đường hầm DNS và ICMP, TURN, `realm`, script Lua. Máy chủ dùng chúng sẽ được báo rõ.
- Sửa lỗi kết nối bị treo khi có rất nhiều kết nối cùng lúc qua HTTP/1.1.
- Sửa `?ed=` của HTTPUpgrade.
- HTTP/3 nhận ra ngay khi máy chủ đã tắt hoặc khởi động lại.
- Những gì máy chủ hoặc app kịp nói ngay trước khi ngắt kết nối đột ngột không còn bị mất.
- Máy chủ DNS ngoài proxy ghi bằng tên (ví dụ `https://dns.google/dns-query`) giờ chạy đúng.
- Chế độ VPN tự chạy tiếp sau khi cập nhật app hoặc sau khi app bị đóng đột ngột.
- Trang chính nói đúng khi nhà cung cấp DNS riêng tư không trả lời.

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
