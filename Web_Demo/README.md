# Chương trình demo — phát hiện xâm nhập và thống kê cảnh báo sai

Project I — Hoàng Tùng Lâm, MSSV 202416541

Chương trình web chạy trên localhost (viết bằng Streamlit). Chương trình đọc file CSV NetFlow, phân loại từng flow là Benign hay Attack bằng mô hình đã huấn luyện, hiển thị danh sách cảnh báo, thống kê các trường hợp phân loại sai, tính chỉ số (nếu file có nhãn) và giải thích vì sao một flow bị cảnh báo.

## Cấu trúc

```
Web_Demo/
├── README.md
├── Source_files/
│   ├── app.py                  giao diện Streamlit
│   ├── ids_core.py             đọc CSV, tiền xử lý, phân loại, giải thích, thống kê
│   ├── chay_ung_dung.bat       chạy trên Windows
│   ├── chay_ung_dung.sh        chạy trên macOS / Linux
│   ├── models/                 decision_tree.json, random_forest.json.gz, xgboost.json, metadata.json
│   └── data/                   demo_18_02_2015_100k.csv.gz (100.000 flow ngày 18/02/2015, có nhãn)
└── Configuration/
    ├── requirements.txt        thư viện cần cài
    └── config.toml             cấu hình Streamlit (cho phép tải file tới 1 GB)
```

Mô hình trong `models/` được xuất từ notebook `03_xuat_mo_hinh.ipynb` (thư mục `Source_Code`), nên không cần tải bộ dữ liệu gốc hay huấn luyện lại để chạy demo.

## 1. Cài đặt và chạy

**Yêu cầu:** Python 3.10 trở lên (https://www.python.org/downloads/). Trên Windows khi cài nhớ tick "Add python.exe to PATH". Lần chạy đầu cần có mạng để cài thư viện.

**Windows:** vào thư mục `Source_files`, nháy đúp `chay_ung_dung.bat`.

**macOS / Linux:**
```bash
cd Source_files
chmod +x chay_ung_dung.sh
./chay_ung_dung.sh
```

Lần đầu script sẽ tạo môi trường ảo `.venv`, cài thư viện trong `Configuration/requirements.txt` và chép `Configuration/config.toml` vào `.streamlit/`. Mất vài phút, các lần sau mở ngay. Trình duyệt tự mở http://localhost:8501. Muốn tắt thì đóng cửa sổ dòng lệnh hoặc nhấn Ctrl+C.

**Chạy bằng lệnh (nếu script lỗi):**
```bash
cd Source_files
python -m venv .venv
.venv\Scripts\python -m pip install -r ..\Configuration\requirements.txt      # macOS/Linux: .venv/bin/python, ../Configuration/
mkdir .streamlit
copy ..\Configuration\config.toml .streamlit\config.toml                     # macOS/Linux: cp
.venv\Scripts\python -m streamlit run app.py
```

## 2. Cách dùng

**Thanh bên trái**

| Mục | Ý nghĩa |
|---|---|
| Mô hình | DecisionTree (mô hình chính), RandomForest, XGBoost |
| Ngưỡng cảnh báo | Điểm ≥ ngưỡng thì cảnh báo. Mặc định là ngưỡng chọn trên validation. Tăng ngưỡng thì ít báo nhầm hơn nhưng dễ bỏ sót |
| Dữ liệu đầu vào | File demo có sẵn, tải file CSV lên (`.csv`, `.csv.gz`, `.zip`, tối đa 1 GB) hoặc nhập đường dẫn file trên máy |
| Cách đọc file | Đọc toàn bộ, lấy mẫu ngẫu nhiên N flow (cho file vài GB) hoặc chỉ đọc N dòng đầu |

**Các tab**

| Tab | Nội dung |
|---|---|
| Tổng quan | Số flow, số cảnh báo; Precision, Recall, F1, FPR, FP, FN; ma trận nhầm lẫn; phân bố điểm |
| Cảnh báo | Danh sách flow bị cảnh báo (tải về CSV được); gộp cảnh báo cùng cặp IP trong một cửa sổ thời gian thành sự cố (đếm sự cố giả và sự cố tấn công phát hiện được); thống kê theo subnet, giao thức, dịch vụ |
| Phân loại sai | FP theo nhóm, Recall từng loại tấn công, danh sách FP và FN |
| Giải thích quyết định | Chọn một flow, xem đường đi qua Decision Tree: từng điều kiện, giá trị của flow, số flow train tại mỗi nút |
| So sánh mô hình | Chạy cả 3 mô hình trên cùng file và so sánh FP, FN, Recall |
| Mô hình | Cấu hình, ngưỡng, danh sách đặc trưng, phiên bản thư viện |

**Thử nhanh:** chọn File demo, tab Tổng quan sẽ có 8.954 cảnh báo, trong đó 21 cảnh báo sai (Recall 0,9913). Sang tab Phân loại sai để thấy cảnh báo sai tập trung ở ICMP và subnet 10.40.85.x, rồi sang tab Giải thích quyết định để xem vì sao một flow ICMP bình thường bị báo nhầm.

**File đầu vào:** CSV có các cột NetFlow giống `NF-UNSW-NB15-v3.csv`. Cột `Label` (0/1) và `Attack` không bắt buộc: có thì chương trình tính chỉ số, không có thì chỉ thống kê cảnh báo. Thiếu cột đặc trưng nào thì chương trình báo tên cột đó.

**Dùng không cần giao diện:**
```bash
.venv\Scripts\python ids_core.py data/demo_18_02_2015_100k.csv.gz --out ket_qua.csv
.venv\Scripts\python ids_core.py <file_lon>.csv --sample 1000000
```

## 3. Lưu ý

- Ngày 22-23/01/2015 là dữ liệu đã dùng để huấn luyện. Chạy trên file CSV gốc đầy đủ sẽ cho chỉ số cao hơn thực tế, nên để đánh giá thì dùng dữ liệu ngày 18/02/2015 (file demo).
- Mô hình chỉ học trên dữ liệu UNSW-NB15. Một thử nghiệm sơ bộ trên bộ NetFlow v3 khác cho tỷ lệ cảnh báo sai tăng mạnh, nên muốn dùng cho mạng khác phải đánh giá và huấn luyện lại.
- IP, subnet, giao thức chỉ dùng để thống kê, mô hình không dùng IP.

## Đo hiệu năng

```bash
cd Source_files
python do_hieu_nang.py
```

In ra kích thước file mô hình, thời gian dự đoán và bộ nhớ khi phân loại 100.000 flow của file demo.
