# Đặc tả & Prompt giao GitHub Copilot: Windows Route Manager (Portable `.exe`)

## 1. Mục tiêu sản phẩm

Xây dựng ứng dụng **Windows Route Manager & Analyzer** chạy dạng **Portable `.exe` đơn file** (không cần cài đặt, chạy 100% offline trên Windows 10/11), mang lại trải nghiệm mượt mà hơn bản `.hta` (hỗ trợ DPI scaling sắc nét trên màn hình 4K/2K, resize cửa sổ tự do, quét trực tiếp card mạng & bảng định tuyến không cần qua file trung gian, thực thi lệnh `route` có nâng quyền Administrator an toàn).

## 2. Lựa chọn Tech Stack tối ưu cho GitHub Copilot

Gợi ý 2 hướng build ra 1 file `.exe` portable gọn nhẹ:

* **Hướng A (Khuyên dùng — Nhẹ, giao diện Web hiện đại, chạy Native WebView2):**

  * Backend/Host: **C# (.NET 8 + WebView2)** hoặc **Go (`webview2` / `wails`)** xuất single-file executable hoặc rust/ go....

  * Frontend: HTML/CSS/JS (kế thừa giao diện Dark/Light, Subnet calculator, Parser, Route Print table từ bản `.hta`).

  * Quét hệ thống: Gọi trực tiếp Win32 API / PowerShell (`Get-NetIPConfiguration`, `route print -4`) và trả JSON thẳng cho giao diện.

* **Hướng B (Thuần Native Windows Desktop — Không phụ thuộc WebView2):**

  * **C# (.NET 8 WinForms / WPF)** publish dạng `PublishSingleFile=true`, `SelfContained=false` (hoặc `true`).

## 3. Các yêu cầu nghiệp vụ bắt buộc (Kế thừa & nâng cấp từ `.hta`)

1. **An toàn tuyệt đối cho bảng định tuyến:**

   * **Không có nút/tùy chọn `-f` (Flush)** trong trình tạo lệnh (`ADD`, `CHANGE`, `DELETE`, `PRINT`). Nếu tính năng Phân tích cú pháp phát hiện người dùng dán lệnh có `-f`, phải cảnh báo đỏ rõ ràng.

2. **Phân biệt rõ ràng Mạng Đích (Destination) và Mạng Nguồn (Source):**

   * `Destination` & `Subnet Mask` / `CIDR (/0-/32)`: Ghi rõ là thông số của **Mạng Đích / Thiết bị đích** cần truy cập tới (kèm tính toán Network ID, Broadcast, dải Host khả dụng và cảnh báo lệch bit Network ID).

   * `Gateway` & `Interface (IF)`: Ghi rõ là thông số thuộc **Mạng Nguồn** (Next-Hop IP cùng lớp mạng nguồn và số hiệu card mạng cục bộ trên máy đang cấu hình).

3. **Quét trực tiếp Card mạng & Bảng Route thật (1-Click, không cần copy/paste):**

   * Nút quét trực tiếp danh sách card mạng (`InterfaceIndex`, `InterfaceAlias`, `InterfaceDescription`, `IPv4Address`, `MacAddress`) nạp thẳng vào **Dropdown Interface** (kèm tùy chọn *Tự động chọn theo Gateway* và *Nhập tay IF*).

   * Nút quét trực tiếp bảng định tuyến (`route print -4` và `route print`), hiển thị dạng bảng tương tác: bấm vào dòng bất kỳ để xem giải nghĩa hoặc tạo nhanh lệnh `CHANGE` / `DELETE`.

4. **Phân tích cú pháp & Giải nghĩa lệnh (`route`):**

   * Bóc tách từng token (`route`, `-p`, `-4`/`-6`, `add/change/delete/print`, `destination`, `mask`, `gateway`, `metric`, `if`), giải nghĩa tiếng Việt dễ hiểu và hiển thị câu diễn giải hành động trực tiếp.

5. **Thực thi lệnh & Lưu trữ Offline:**

   * Hỗ trợ **Chạy trực tiếp trên Windows** (tự động xin quyền Administrator qua UAC khi cần), **Copy lệnh**, **Xuất file `.bat`**, và **Lưu danh sách lệnh** ra file JSON/config đặt ngay cạnh file `.exe` (chuẩn Portable).

6. **Cửa sổ & Màn hình:**

   * Hỗ trợ kéo dãn kích thước tự do, phóng to toàn màn hình, nhớ vị trí/kích thước cửa sổ và giao diện Sáng/Tối.

## 4. Prompt copy dán thẳng cho GitHub Copilot (Yêu cầu đóng gói ra `.exe` luôn)

> **Copy đoạn dưới đây dán vào GitHub Copilot Chat / Copilot Workspace / Agent:**
>
> ```
> Hãy xây dựng VÀ ĐÓNG GÓI TRỰC TIẾP RA FILE `.exe` PORTABLE cho tôi ứng dụng Windows desktop tên là `WinRouteManagerPortable.exe` (chạy 100% offline trên Windows 10/11).
> 
> BẮT BUỘC: Sau khi viết xong mã nguồn, hãy tự chạy lệnh build/publish trên terminal để xuất ra file `.exe` hoàn chỉnh (single-file portable) và báo cho tôi biết chính xác đường dẫn file `.exe` đã build được để tôi copy chạy thử ngay.
> 
> Yêu cầu chi tiết:
> 1. Giao diện & Cửa sổ:
>    - Cửa sổ native hỗ trợ resize tự do, maximize, DPI-aware, có chế độ Dark/Light theme, lưu trạng thái cửa sổ và danh sách lệnh đã lưu vào file `config.json` nằm cùng thư mục với file `.exe` (chuẩn portable, không ghi lung tung).
> 2. Tab 1 - Tạo & Thực thi Route (ADD / CHANGE / DELETE / PRINT):
>    - Tuyệt đối KHÔNG đưa tùy chọn `-f` (flush) vào trình tạo lệnh để tránh mất toàn bộ route.
>    - Ghi nhãn rõ ràng phân biệt thông số Mạng Đích (`Destination`, `Subnet Mask` + đồng bộ hai chiều với dropdown CIDR `/0` đến `/32`) và thông số Mạng Nguồn (`Gateway` Next-Hop cùng lớp mạng nguồn, `Interface / IF` dạng Dropdown).
>    - Tự động tính Network ID, Broadcast, dải Host khả dụng, số IP khả dụng và cảnh báo nếu `Destination` không khớp bit với `Subnet Mask`.
>    - Có khung diễn giải hành động trực tiếp, nút Copy lệnh, nút Xuất file `.bat`, và nút Chạy trực tiếp trên Windows (tự động nâng quyền Administrator qua UAC khi chạy ADD/CHANGE/DELETE, sau đó tự quét làm mới bảng route).
> 3. Quét Card mạng & Bảng định tuyến thật (1-Click):
>    - Có nút quét trực tiếp danh sách card mạng Windows (`InterfaceIndex`, `InterfaceAlias`, `InterfaceDescription`, `IPv4Address`, `MacAddress`) và đổ thẳng vào Dropdown `Interface / IF` (mặc định có lựa chọn "Tự động chọn theo Gateway" và "Nhập tay IF").
>    - Có nút quét trực tiếp `route print -4` (IPv4) và `route print` (tất cả), hiển thị thành bảng có phân loại (Default Route, On-link Subnet, Host Route /32, Loopback, Multicast/Broadcast...), đánh dấu tuyến Persistent, cho phép click chọn dòng để xem giải nghĩa hoặc tạo nhanh lệnh CHANGE / DELETE.
> 4. Tab 2 - Phân tích & Giải nghĩa lệnh:
>    - Cho phép dán bất kỳ câu lệnh `route` nào, bóc tách từng thành phần và giải nghĩa bằng tiếng Việt, phân biệt rõ Mạng Đích vs Mạng Nguồn.
>    - Nếu lệnh dán vào có cờ `-f`, phải hiển thị cảnh báo đỏ nguy hiểm rõ ràng; có nút nạp lệnh ngược sang tab Tạo lệnh (tự bỏ `-f`).
> ```