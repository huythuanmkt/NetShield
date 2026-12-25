# 🛡️ NetShield — Giám sát chặn quảng cáo theo thời gian thực

**NetShield** là ứng dụng chặn quảng cáo toàn hệ thống cho máy tính Windows, chia sẻ bộ lọc qua Wi-Fi cho điện thoại và Smart TV trong gia đình, kiểm soát dịch vụ & khung giờ cho trẻ nhỏ, hỗ trợ **Chế độ Tập trung (Focus Mode)**, **Chặn quảng cáo ngụy trang (CNAME Cloaking)** và **điều khiển từ xa qua Telegram Bot**.

---

## ✨ Tính năng nổi bật

### 1. Chặn quảng cáo toàn máy, Chế độ Tập trung & Biểu đồ lịch sử 7 / 30 ngày
Bật/tắt bảo vệ tức thì chỉ với một nút gạt. Hỗ trợ **Tạm dừng nhanh 5 / 15 / 30 phút** và **Chế độ Tập trung (Focus Mode) 30 / 60 / 120 phút** để tạm chặn mạng xã hội, YouTube, mua sắm và game chỉ bằng 1 chạm. Theo dõi trực quan số quảng cáo đã chặn, **dung lượng băng thông ước tính tiết kiệm** và biểu đồ lưu lượng **20 phút / 7 ngày / 30 ngày**. Khi tắt hoặc thoát ứng dụng, mạng Windows tự động trở về trạng thái ban đầu an toàn.

![Tổng quan NetShield - Giao diện Tối](docs/screenshots/01-dashboard-dark.png)

---

### 2. Giao diện hiện đại (Tối nền đen / Sáng nền trắng) & Thu gọn thanh bên
Thiết kế tối giản sử dụng phông chữ **Google Sans**, chuyển đổi mượt mà giữa **Giao diện Tối (nền đen)** và **Giao diện Sáng (nền trắng)**, hỗ trợ **thu gọn thanh điều hướng bên trái** để mở rộng không gian hiển thị và thu gọn xuống khay hệ thống (System Tray) cực nhẹ.

![Tổng quan NetShield - Giao diện Sáng](docs/screenshots/02-dashboard-light.png)

---

### 3. Chia sẻ bộ lọc qua Wi-Fi cho Điện thoại & Smart TV
Biến máy tính thành trung tâm lọc quảng cáo cho cả nhà không cần cài app trên điện thoại:
- Tự nhận diện IP mạng Wi-Fi, tạo **Mã QR** mở trang hướng dẫn và **kiểm tra chặn quảng cáo trực tiếp** trên iPhone, Android và **Smart TV** (Samsung, LG WebOS, Android TV).
- **Tự nhận diện hãng thiết bị** (Apple, Samsung, Xiaomi, LG...), cho phép đặt tên gợi nhớ, tạm bỏ qua lọc, cài đặt quy tắc riêng hoặc **xóa thiết bị** khỏi danh sách.
- Tự động cảnh báo nếu router cấp lại IP LAN mới cho máy tính.

![Chia sẻ bộ lọc qua Wi-Fi, Mã QR và Thiết bị](docs/screenshots/03-wifi-share.png)

---

### 4. Nhật ký truy cập & Chặn quảng cáo tầng sâu theo thời gian thực
Xem mọi tên miền máy tính, điện thoại và TV đang kết nối theo từng giây, lọc theo thiết bị hoặc trạng thái, và nhấn **Chặn** hoặc **Cho phép** ngay trên từng dòng:
- **Chặn quảng cáo ngụy trang (CNAME Cloaking):** Phát hiện và chặn tracker ẩn dưới tên miền chính chủ.
- **Ngăn ứng dụng vượt bộ lọc (Canary Guard):** Giữ bộ lọc Wi-Fi luôn có hiệu lực với Firefox DoH và Apple iCloud Private Relay.
- **Bộ nhớ đệm tối ưu:** Phản hồi siêu nhanh dưới 1 ms ngay cả khi tải nhiều thiết bị cùng lúc.

![Nhật ký truy vấn thời gian thực](docs/screenshots/04-query-log.png)

---

### 5. Bộ lọc quảng cáo đa nguồn & Tên miền nội bộ (Custom DNS Rewrites)
Gom gọn thành 4 mục **Nguồn bộ lọc**, **Chặn & Ngoại lệ**, **Tên miền nội bộ** và **Kiểm tra tên miền**:
- Tích hợp sẵn các bộ lọc uy tín quốc tế và Việt Nam: **AdGuard**, **StevenBlack**, **HostsVN**, **OISD**, **Phishing Army** và **HaGeZi Threat Intelligence**.
- **Tên miền nội bộ:** Tự đặt tên miền ngắn gọn như `router.home`, `nas.local` trỏ về thiết bị trong mạng LAN cho cả PC lẫn điện thoại Wi-Fi.

![Bộ lọc quảng cáo](docs/screenshots/05-filters.png)

![Ánh xạ tên miền nội bộ](docs/screenshots/10-dns-rewrites.png)

---

### 6. Chặn dịch vụ 1 chạm & Kiểm soát gia đình theo khung giờ
- Bật/tắt chặn nhanh theo nhóm: **Chống lừa đảo & Mã độc VN** (kèm cảnh báo nổi Windows), **Quảng cáo Smart TV**, **Nội dung 18+**, **Cờ bạc**, **TikTok**, **Facebook**, **Instagram**, **YouTube**, **Mua sắm**, **Game phổ biến** và **Tìm kiếm an toàn (SafeSearch)**.
- Thiết lập **quy tắc riêng & lịch chặn theo khung giờ** cho từng thiết bị (ví dụ khóa mạng giờ đi ngủ `22:00 – 06:00` hoặc chặn TikTok/Game trong giờ học cho iPad của trẻ nhỏ).

![Chặn dịch vụ và kiểm soát gia đình](docs/screenshots/06-services-family.png)

![Quy tắc và lịch chặn riêng cho từng thiết bị](docs/screenshots/07-device-schedule.png)

---

### 7. Điều khiển từ xa qua Telegram Bot & Báo cáo cuối ngày tự động
Quản lý toàn bộ NetShield ngay trên Telegram từ bất kỳ đâu (không cần mở cổng Router):
- Ghép nối tài khoản an toàn bằng **mã 6 số (`/pair`)**, chỉ tài khoản được cấp phép mới có quyền gửi lệnh.
- Điều khiển bằng **bảng nút bấm trực quan (`/menu`)** hoặc lệnh nhanh: bật/tắt DNS, tạm dừng 5/15/30 phút, **Chế độ Tập trung (`/focus`)**, xem **báo cáo 7 ngày (`/report`)**, bật/tắt Wi-Fi Share, bật/tắt dịch vụ, quản lý từng thiết bị, thêm Blacklist/Whitelist.
- Chủ động gửi cảnh báo lừa đảo, đổi IP Wi-Fi, thiết bị mới và **Báo cáo tổng kết cuối ngày tự động (Daily Digest)** theo khung giờ tùy chọn.

![Điều khiển từ xa qua Telegram Bot](docs/screenshots/08-telegram-bot.png)

![Thông báo tự động và Báo cáo cuối ngày qua Telegram](docs/screenshots/12-telegram-digest.png)

---

### 8. Chẩn đoán mạng 1 chạm, Đo tốc độ DNS, Sao lưu & Tự động cập nhật
Cài đặt được gom gọn thành 4 nhóm (**Chung & Giao diện**, **Mạng & DNS**, **Bảo trì & Sao lưu**, **Cập nhật phần mềm**):
- **Chẩn đoán mạng & Đo tốc độ DNS 1 chạm:** Kiểm tra sức khỏe toàn diện và đo độ trễ thực tế tới Cloudflare, Google, Quad9, AdGuard kèm nút chọn máy chủ nhanh nhất.
- **Tự khởi động cùng Windows** chạy ngầm không hiện hộp thoại UAC & **Xuất / Nhập sao lưu cấu hình (`.json`)**.
- **Tự động kiểm tra, tải về và cài đặt phiên bản mới** trực tiếp từ GitHub Releases.

![Chẩn đoán mạng và Đo tốc độ DNS 1 chạm](docs/screenshots/11-diagnostics-benchmark.png)

![Cài đặt gọn gàng, thanh bên thu gọn và tự động cập nhật](docs/screenshots/09-settings-update.png)

---

## 📥 Tải về và cài đặt

Truy cập mục **[Releases](https://github.com/huythuanmkt/NetShield/releases)** để tải bộ cài đặt chính thức cho Windows:
- **Windows 64-bit (`win64`):** `NetShield-DNS-Setup-2.2.0-win64.exe`
- **Windows 32-bit (`win86`):** `NetShield-DNS-Setup-2.2.0-win86.exe`

Chạy tệp cài đặt và làm theo hướng dẫn trên màn hình để hoàn tất.
