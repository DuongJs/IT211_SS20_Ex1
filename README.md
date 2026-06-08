# Báo Cáo Tích Hợp Module Xác Thực & Bảo Mật

## 1. Phân tích sự khác biệt cốt lõi giữa Access Token và Refresh Token

Trong kiến trúc bảo mật với JWT, Access Token và Refresh Token phục vụ những mục đích khác nhau, bổ trợ cho nhau nhằm cân bằng giữa trải nghiệm người dùng và tính bảo mật:

* **Access Token**:
    * **Mục đích**: Cấp quyền truy cập tức thời vào các API nghiệp vụ của hệ thống (ví dụ: lấy thông tin nội bộ, tạo mới dữ liệu). Access Token chứa trực tiếp một số thông tin (claims) như roles, username để phía Server xác thực và phân quyền nhanh chóng mà không cần luôn phải gọi DB.
    * **Vòng đời (Lifespan)**: Rất ngắn (thường 15-30 phút).
    * **Phương án lưu trữ an toàn phía Client**: Cần được lưu trữ trên bộ nhớ (Memory/State) của ứng dụng Frontend (như React/Vue) để ngăn ngừa tấn công đánh cắp bằng mã độc và tránh được việc lưu cứng gây dễ bị lộ. Có thể lưu qua biến cục bộ, biến framework context.

* **Refresh Token**:
    * **Mục đích**: Được dùng duy nhất để xin cấp lại (refresh) một Access Token mới mà không buộc người dùng phải đăng nhập lại mỗi khi Access Token cũ hết hạn.
    * **Vòng đời (Lifespan)**: Dài (thường từ 1 tuần - 1 tháng hoặc vĩnh viễn tùy nghiệp vụ).
    * **Phương án lưu trữ an toàn phía Client**: Thường thiết kế lưu trữ ở HTTP-only, Secure Cookies. Việc này sẽ ngăn cản quá trình truy cập qua Javascript (chống lại tấn công XSS) bởi token này có thời gian tồn tại dài nên nếu lộ sẽ rất nguy hiểm.

## 2. Rủi ro khi lộ Token & Vai trò của cờ revoked / expired trong thiết kế

* **Rủi ro khi lộ Token**:
    * Lộ Access Token: Kẻ tấn công có thể mạo danh người dùng để thực hiện các thao tác phá hoại hoặc lấy trộm dữ liệu, vì token mang thông tin được ký nhận diện người dùng. Tuy nhiên do hạn dùng ngắn, kẻ xấu chỉ thực hiện được trong thời gian hẹp.
    * Lộ Refresh Token: Nếu kẻ xấu có được, họ sẽ liên tục sinh ra được các Access Token mới tiếp theo và chiếm đoạt hoàn toàn phiên làm việc trong một thời gian dài.

* **Cách thiết kế Database phòng ngự (revoked, expired)**:
    * Xây dựng hệ thống bảng `tokens` lưu trữ trong database và kiểm tra trong `JwtAuthenticationFilter` cho phép chúng ta biến một token vốn "không có trạng thái" (stateless) thành "có trạng thái" ở mức độ cưỡng chế.
    * Khi phát hiện bất thường hoặc khi người dùng chủ động **đăng xuất**, chúng ta cập nhật cờ `revoked = true` (thu hồi) và `expired = true` cho cả Access lẫn Refresh Token.
    * Cho dù kẻ tấn công lúc đấy đang giữ 1 Access Token (vẫn còn thời hạn sống được ghi trên chuỗi JWT), nhưng khi gửi Request qua Server thì sẽ lập tức bị filter chặn lại (vì `revoked = true` trong database). Bằng cách này, chúng ta khắc phục được nhược điểm chí mạng của Stateless JWT (rất khó vô hiệu hoá token sớm) và bảo vệ an toàn cao nhất cho ứng dụng, đồng thời giữ nguyên lịch sử (không xóa token - Hard Delete) để tracking/audit log.

