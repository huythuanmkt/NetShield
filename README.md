# NetShield DNS — Chặn Quảng Cáo DNS & Chia Sẻ Bộ Lọc Qua Wi-Fi

Ứng dụng Desktop Windows (Electron + Node.js) giúp chặn quảng cáo ở tầng DNS cho chính máy tính Windows và chia sẻ bộ lọc đó cho điện thoại iPhone/Android kết nối cùng mạng Wi-Fi.

## Tính năng chính

- **Chặn quảng cáo DNS hiệu năng cao (UDP + TCP cổng 53, IPv4 + IPv6 `::1`)**:
  - Hỗ trợ cả **UDP thượng nguồn** (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`, AdGuard DNS) và **DNS-over-HTTPS (DoH)**.
  - Bộ nhớ đệm DNS LRU trong RAM giảm độ trễ xuống `< 1 ms`.
  - Chặn tức thì bằng phản hồi `0.0.0.0` / `::` (hoặc `NXDOMAIN`), kèm chống bỏ qua qua bản ghi `HTTPS` trên Safari/Chrome.
- **Tự động tích hợp Windows an toàn**:
  - Tự động sao lưu cấu hình DNS cũ và chuyển DNS Windows về `127.0.0.1` (cùng chặn rò rỉ IPv6 `::1`).
  - Tự động khôi phục lại DNS gốc của Windows khi tắt bảo vệ hoặc thoát ứng dụng.
  - Kèm script khôi phục khẩn cấp `restore-dns.bat` trong trường hợp máy mất điện đột ngột.
- **Chia sẻ bộ lọc qua Wi-Fi cho điện thoại**:
  - Tự động nhận diện tên Wi-Fi (SSID) và địa chỉ IP LAN của máy tính.
  - Tự động mở quy tắc Windows Firewall chỉ giới hạn trong `LocalSubnet` (mạng riêng tư), ngăn biến máy thành Open Resolver.
  - Tạo **Mã QR** mở trang hướng dẫn tiếng Việt + **công cụ kiểm tra chặn quảng cáo trực tiếp** trên điện thoại (iOS & Android).
  - Theo dõi thiết bị theo IP, đặt tên gợi nhớ (vd: *iPhone 15 Pro*) và tạm bỏ qua bộ lọc cho riêng từng máy.
- **Bộ lọc quảng cáo linh hoạt**:
  - Có sẵn bộ lọc ngoại tuyến (quốc tế + mạng quảng cáo Việt Nam) hoạt động ngay khi mở.
  - Tự động cập nhật **AdGuard DNS Filter**, **StevenBlack Unified Hosts**, **HostsVN (Việt Nam)**, **OISD Small**, **EasyPrivacy** + hỗ trợ thêm URL tùy chỉnh.
  - Tùy chỉnh Blacklist / Whitelist, kiểm tra tên miền trực tiếp và chặn/cho phép 1 chạm ngay từ Nhật ký truy vấn real-time.
- **Ứng dụng Desktop + Khay hệ thống (System Tray)**:
  - Thu gọn xuống khay hệ thống chạy ngầm, biểu tượng đổi màu theo trạng thái (Đang bảo vệ / Đang chia sẻ Wi-Fi / Tạm dừng).

## Cách chạy ứng dụng

### Cách 1 (Khuyên dùng — đầy đủ quyền mở cổng 53, đổi DNS Windows & Firewall)
Nhấp đúp vào file **`start-as-admin.bat`** trong thư mục dự án và chọn **Yes** khi Windows hỏi quyền Administrator.

### Cách 2 (Chạy từ Terminal / PowerShell)
```powershell
npm.cmd install
npm.cmd start
```
*(Nếu chạy không có quyền Administrator, ứng dụng vẫn mở được giao diện và hiển thị nút **"Chạy với quyền Admin"** ngay trên thanh cảnh báo.)*

## Khôi phục DNS khẩn cấp
Ứng dụng tự động khôi phục DNS gốc và gỡ rule Firewall khi bạn bấm **Thoát**. Nếu máy tính bị tắt đột ngột khi đang bật lọc DNS, chỉ cần nhấp đúp **`restore-dns.bat`** để đưa DNS Windows về mặc định ngay lập tức.

## Chạy bộ kiểm thử tự động
```powershell
npm.cmd test
```
