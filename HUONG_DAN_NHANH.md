# Hướng dẫn nhanh: AI Security Auditor

Làm theo ba phần dưới đây là bạn cài xong, quét được dự án mẫu và vá nó từ hạng F lên hạng A.
Phần mềm chạy trên máy bạn. Mã nguồn không rời máy, trừ khi bạn tự chọn nhà cung cấp AI trực tuyến và bấm đồng ý.

## 1. Cài và mở

Bạn cần Windows 11 và Python 3.12, 3.13 hoặc 3.14. Lần cài đầu cần có mạng.

1. Mở thư mục phần mềm, bấm đúp `setup.bat`.
2. Nếu Windows hiện khung xanh "Windows protected your PC", bấm **More info**, rồi **Run anyway**.
   Khung này chỉ hiện khi thư mục được tải từ mạng về. Chỉ bấm tiếp nếu bạn tin nơi mình lấy phần mềm.
3. Chờ tới dòng `Xong. Bấm đúp run.bat để mở phần mềm.` rồi nhấn một phím để đóng cửa sổ.

![Cửa sổ cài đặt báo xong](docs/anh/0a-cai-dat.png)

4. Bấm đúp `run.bat`. Trình duyệt tự mở. Giữ cửa sổ đen này trong lúc dùng, đóng nó là tắt phần mềm.

![Cửa sổ chạy phần mềm](docs/anh/0b-chay.png)

Màn hình đầu tiên trông như sau:

![Màn hình Kiểm toán mới](docs/anh/1-mo-ung-dung.png)

## 2. Có cần AI không?

Không bắt buộc. **Quét nhanh**, bản vá theo khuôn và hoàn tác đều chạy không cần AI. Muốn thử ngay thì sang phần 3.

Muốn AI viết thêm lời giải thích và bản vá cho lỗi không có khuôn sẵn:

1. Cài Ollama từ https://ollama.com/download.
2. Mở Terminal, gõ lệnh sau. File tải về khoảng 6 GB.

```powershell
ollama pull qwen3.5:9b
```

3. Trong phần mềm, vào **Cài đặt**, bấm **Kiểm tra kết nối**. Phần mềm cho model làm 8 ca mẫu để biết tin được tới đâu. Mất khoảng một phút.

![Kết quả kiểm tra kết nối AI](docs/anh/10-cai-dat-ai.png)

Model không đạt 7 trên 8 ca thì chỉ được viết giải thích, không được đổi kết luận của phân tích tĩnh.
Với `qwen3.5:9b` chuyện này là bình thường. Bạn vẫn dùng được **Kiểm toán chuẩn** và **Kiểm toán sâu**.

## 3. Quét, xem và vá dự án mẫu

### Bước 1. Quét
Ở màn hình **Kiểm toán mới**, bấm **Thử với dự án mẫu**. Phần mềm chép một bản sạch rồi quét, mất vài giây.
Xong thì bấm **Xem kết quả**.

![Quét xong dự án mẫu](docs/anh/2-quet-xong.png)

### Bước 2. Xem Tổng quan
Dự án mẫu được 10 điểm, hạng F: 5 lỗi thật và 3 báo động giả đã lọc. Bấm **Vá lỗi nặng nhất**.

![Tổng quan hạng F](docs/anh/3-tong-quan.png)

### Bước 3. Xem đường đi của dữ liệu
Hàng ô ở giữa cho biết dữ liệu người dùng gửi vào đi qua đâu và tới dòng nào thì gây hại.
Các dòng đó được tô vàng trong khung mã bên dưới.

![Đường đi của dữ liệu trong lỗi chèn SQL](docs/anh/4-duong-di-du-lieu.png)

### Bước 4. Xem một ca bị loại
Bấm **Báo động giả** ở cột trái. Mỗi ca ghi rõ dòng mã nào đã bảo vệ nên không phải lỗi.

![Một báo động giả và lớp bảo vệ của nó](docs/anh/8-bao-dong-gia.png)

### Bước 5. Áp bản vá
Quay lại **Đã xác minh**, chọn một lỗi, kéo xuống **Bản vá**. Bên trái là mã cũ, bên phải là mã mới.
Bấm **Áp dụng an toàn**.

![Bản vá so sánh hai cột](docs/anh/5-ban-va.png)

Hộp xác nhận cho biết file nào sẽ bị sửa và bản sao lưu nằm ở đâu. Bấm **Áp dụng**.

![Hộp xác nhận trước khi ghi file](docs/anh/6-xac-nhan.png)

Phần mềm ghi file, phân tích lại và báo điểm mới. Đổi ý thì bấm **Hoàn tác** ngay dưới bản vá, file trở lại đúng như cũ.

![Đã vá, điểm từ 10 lên 50](docs/anh/7-da-va.png)

### Bước 6. Lên hạng A
Làm lại bước 5 với bốn lỗi còn lại. Điểm đi từ 50, 65, 80, 95 lên 100.

![Tổng quan hạng A](docs/anh/9-hang-a.png)

Giờ bạn quét dự án của mình được rồi: vào **Kiểm toán mới**, chọn thư mục, file ZIP hoặc link Git.
Báo cáo HTML, Markdown và JSON nằm ở **Lịch sử và báo cáo**.

Hạng A nghĩa là phần mềm không còn thấy loại lỗi nào nó biết tìm. Nó không chứng minh dự án hết lỗi.

## Sáu lỗi thường gặp

| Bạn thấy | Cách sửa |
|---|---|
| `Chua tim thay Python 3.12, 3.13 hoac 3.14` | Gõ `winget install Python.Python.3.12` trong Terminal, đóng mọi cửa sổ lệnh, chạy lại `setup.bat`. |
| `Cài thư viện chưa xong` | Kiểm tra mạng hoặc proxy của công ty rồi chạy lại `setup.bat`. Chạy lại nhiều lần không sao. |
| Trình duyệt không tự mở, hoặc cổng 8000 đang bận | Mở đúng địa chỉ ghi trong cửa sổ đen. Phần mềm tự dùng cổng 8001 đến 8019 khi 8000 bận. |
| Phần mềm báo Ollama chưa chạy hoặc chưa có model | Mở Ollama, gõ `ollama pull qwen3.5:9b`, rồi bấm **Kiểm tra kết nối** trong **Cài đặt**. |
| `đã thay đổi từ lúc tạo bản vá` | Bạn đã sửa file đó sau khi quét. Bấm **Quét lại** ở Tổng quan để có bản vá mới. |
| Không tích được ô chạy bộ test của dự án | Ô này bị khóa với dự án từ ZIP và Git vì test là mã chạy thật trên máy bạn. Với mã bạn tin, giải nén ra rồi quét bằng thẻ **Thư mục trên máy**. |
