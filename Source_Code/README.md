# Project I — Phân tích Network Flow ứng dụng học máy nhằm phát hiện và giảm thiểu cảnh báo sai

Sinh viên: Hoàng Tùng Lâm — MSSV 202416541
GVHD: Nguyễn Thị Thu Giang — Khoa Kỹ thuật Máy tính, Đại học Bách khoa Hà Nội
Dữ liệu: NF-UNSW-NB15-v3

Thư mục này chứa mã nguồn thực nghiệm của đề tài: tiền xử lý dữ liệu, các notebook huấn luyện và đánh giá mô hình (Decision Tree, Random Forest, XGBoost), và notebook xuất mô hình cho chương trình demo. Chương trình demo nằm riêng trong thư mục `Web_Demo`.

## Cấu trúc

```
Source_Code/
├── README.md
├── requirements.txt
└── Source_files/
    ├── chay_notebook.bat               Windows: cài thư viện, tải dữ liệu, mở Jupyter
    ├── chay_notebook.sh                macOS / Linux: như trên
    ├── tai_du_lieu.py                  tải dữ liệu đã chia sẵn vào du_lieu/
    ├── du_lieu/                        (tạo khi tải, không đưa lên Git)
    ├── tien_xu_ly/                     Tuần 4-5, chạy trên máy
    │   ├── run_all.py                  chạy cả 3 bước bên dưới
    │   ├── prepare_data.py             kiểm tra chất lượng, làm sạch, chia 6-2-2 theo nhóm 5-tuple
    │   ├── analyze_details.py          thống kê mô tả (nhãn, đặc trưng, theo ngày)
    │   ├── build_report.py             tạo báo cáo PDF/Markdown và hình của tuần 4-5
    │   └── load_data.py                hàm đọc dữ liệu đã chia
    └── notebooks/                      Chạy trên máy (Jupyter) hoặc Google Colab
        ├── 01_xu_ly_lai_du_lieu.ipynb  xem lại tiền xử lý theo nhận xét của cô (Phần A, B)
        ├── 02_giam_canh_bao_sai.ipynb  chia theo thời gian, phân tích FP, tối ưu (tuần 8-9)
        ├── 03_xuat_mo_hinh.ipynb       huấn luyện lại cấu hình đã chốt và xuất mô hình (tuần 10-11)
        ├── 04_danh_gia_bo_sung.ipynb   khoảng tin cậy, độ ổn định, gộp cảnh báo, baseline
        └── 05_thi_nghiem_bo_sung.ipynb recall theo loại tấn công, hiệu năng, đảo chiều thời gian, bỏ một máy tấn công, đánh giá thử dataset khác
```

## Chạy nhanh trên máy (không cần Colab, không cần tự chia dữ liệu)

Cần Python 3.10 trở lên.

- Windows: vào `Source_files`, nháy đúp `chay_notebook.bat`
- macOS / Linux: `cd Source_files && ./chay_notebook.sh`

Lần đầu script tạo môi trường `.venv`, cài thư viện trong `requirements.txt`, tải 4 file dữ liệu từ mục [Releases](https://github.com/tunglam08082006-bit/project1-ids-ml/releases/tag/du-lieu-v1) vào `Source_files/du_lieu/` rồi mở Jupyter. Mở notebook theo thứ tự 01 → 05, chọn Run → Run All Cells.

| File | Nội dung |
|---|---|
| `NF-UNSW-NB15-v3.csv.gz` | Bộ dữ liệu gốc (nén gzip), các notebook đọc trực tiếp file nén |
| `train.csv.gz`, `validation.csv.gz`, `test.csv.gz` | Kết quả chia ở bước tiền xử lý (mục 2), mỗi nhóm 5-tuple chỉ nằm trong một tập |

**Lưu ý về cách chia.** Ba file `train/validation/test.csv.gz` là bản chia ngẫu nhiên 6-2-2 theo nhóm 5-tuple ở bước tiền xử lý ban đầu. Các notebook 01–05 không huấn luyện trực tiếp trên bản này mà đọc file gốc, bỏ dòng trùng rồi chia lại theo thời gian: train là ngày 22–23/01/2015 (trừ các dòng thuộc validation cũ), validation là các dòng thuộc validation cũ trong ngày 22–23/01, test là toàn bộ ngày 18/02/2015. Ba file trên chỉ dùng để xác định phần validation.

Khi không chạy trên Colab, notebook tự bỏ qua bước kết nối Google Drive và đọc dữ liệu ở `Source_files/du_lieu/`. Muốn để dữ liệu ở chỗ khác thì đặt biến môi trường `P1_DATA_DIR` trỏ tới thư mục đó. Kết quả mỗi lần chạy lưu ở thư mục con trong `du_lieu/`.

Chạy bằng lệnh (nếu script lỗi):
```bash
cd Source_files
python -m venv .venv
.venv\Scripts\python -m pip install -r ..\requirements.txt      # macOS/Linux: .venv/bin/python, ../
.venv\Scripts\python tai_du_lieu.py
.venv\Scripts\python -m jupyter notebook --notebook-dir=notebooks
```

Phần dưới đây mô tả cách tự tạo lại dữ liệu từ đầu và cách chạy trên Colab.

## 1. Chuẩn bị

**Môi trường:** Python 3.10 trở lên (em dùng Python 3.13). Thư viện chính: scikit-learn 1.7.2, XGBoost 3.1.1, pandas, numpy, matplotlib.

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

Trên Google Colab đã có sẵn hầu hết thư viện. Nếu phiên bản khác, chạy thêm ở ô đầu notebook:

```
!pip install scikit-learn==1.7.2 xgboost==3.1.1
```

**Dữ liệu:** tải bộ NF-UNSW-NB15-v3 (khoảng 577 MB) tại https://doi.org/10.48610/6e0eda1, cần 2 file `NF-UNSW-NB15-v3.csv` và `NetFlow_v3_Features.csv`. Dữ liệu không đưa lên GitHub vì quá lớn.

## 2. Chạy tiền xử lý (tuần 4-5)

```bash
cd Source_files/tien_xu_ly
python run_all.py --input <duong_dan>/NF-UNSW-NB15-v3.csv --dictionary <duong_dan>/NetFlow_v3_Features.csv --output ket_qua
```

Chương trình lần lượt: kiểm tra chất lượng dữ liệu, bỏ 14.815 dòng trùng, chia train/validation/test theo tỷ lệ 6-2-2 sao cho mỗi nhóm 5-tuple chỉ nằm trong một tập, thống kê mô tả rồi tạo báo cáo. Kết quả nằm trong thư mục `ket_qua/`, ba file `train.csv.gz`, `validation.csv.gz`, `test.csv.gz` dùng cho các notebook nằm ở `ket_qua/data/`.

## 3. Chạy các notebook trên Colab (không bắt buộc)

1. Tạo thư mục `MyDrive/Project1_v3/` trên Google Drive, chép vào đó file `NF-UNSW-NB15-v3.csv` và 3 file `train/validation/test.csv.gz` ở bước 2 (trong `ket_qua/data/`).
2. Mở các notebook trong `Source_files/notebooks/` trên Colab (File → Upload notebook), chọn Runtime → Run all. Notebook sẽ hỏi quyền truy cập Drive.
3. Chạy theo thứ tự:

| Notebook | Nội dung | Thời gian (CPU) |
|---|---|---|
| `01_xu_ly_lai_du_lieu` | Đưa lại phần dữ liệu đã bỏ, kiểm tra đặc trưng "đường tắt" TTL, chia theo thời gian | 2-3 giờ |
| `02_giam_canh_bao_sai` | Phân tích FP, chỉnh ngưỡng, trọng số lớp, chọn đặc trưng, tối ưu tham số, so sánh trước/sau | 45-70 phút |
| `03_xuat_mo_hinh` | Huấn luyện lại 3 mô hình đã chốt, xuất sang JSON cho chương trình demo | 5-10 phút |
| `04_danh_gia_bo_sung` | Khoảng tin cậy (block bootstrap), độ nhạy của ngưỡng, nhiều seed, kết quả theo giờ, phân tích Benign khó, gộp cảnh báo thành sự cố, cảnh báo 3 mức, calibration, so với baseline | 40-70 phút |
| `05_thi_nghiem_bo_sung` | Recall theo loại tấn công, phân tích sự cố tấn công, hiệu năng, đảo chiều thời gian, bỏ một máy tấn công, đánh giá thử dataset khác | 40-60 phút |

Notebook 01 và 02 có biến `QUICK_MODE` để chạy thử nhanh trên 20% dữ liệu, và `RESUME_RUN` để chạy tiếp nếu bị ngắt giữa chừng. Nếu để dữ liệu ở chỗ khác thì sửa biến `DATA_DIR` ở ô Cấu hình.

Notebook 03 tạo file `goi_mo_hinh.zip`. Giải nén vào `Web_Demo/Source_files/` (ghi đè `models/` và `data/`) để chương trình demo dùng mô hình mới.

## 4. Kết quả chính

Test trên ngày 18/02/2015 (1.218.700 flow), huấn luyện trên ngày 22-23/01/2015, 40 đặc trưng:

| Mô hình | FP (trước → sau tối ưu) | FN (trước → sau) | Recall | F1 |
|---|---|---|---|---|
| Decision Tree (mô hình chính, 27 đặc trưng) | 736 → 377 | 1.751 → 1.048 | 0,9905 | 0,9935 |
| Random Forest (chỉ chỉnh ngưỡng) | 641 → 485 | 420 → 938 | 0,9915 | 0,9935 |
| XGBoost | 559 → 381 | 334 → 1.669 | 0,9849 | 0,9906 |

Kết quả rất cao lúc đầu (F1 ≈ 0,9996) chủ yếu do đặc trưng TTL (một luật `MIN_TTL > 45` đã bắt được 99,86% tấn công) và việc chia trộn hai đợt thu thập, không phải do làm sạch dữ liệu. Vì vậy em bỏ nhóm đặc trưng này và chuyển sang chia theo thời gian. Ngày test đã được xem trong quá trình làm nên các số liệu trên chỉ mang tính tham khảo.

Seed dùng chung: 202416541.

## 5. Đánh giá bổ sung (notebook 04)

Notebook `04_danh_gia_bo_sung` dùng lại cấu hình đã chốt ở notebook 03 và đánh giá thêm: khoảng tin cậy 95% bằng block bootstrap, độ nhạy của ngưỡng, nhiều seed, kết quả theo giờ, FP trong nhóm Benign khó, gộp cảnh báo thành sự cố, cảnh báo 3 mức, kết hợp DT với XGBoost, calibration và so sánh với baseline (luật 1 đặc trưng, cây độ sâu 3, Logistic Regression, Isolation Forest).

Kết quả lưu ở `<thư mục dữ liệu>/danh_gia_bo_sung/<run>/` (trên Colab là `MyDrive/Project1_v3/`), file `tom_tat.md` có sẵn các bảng.

## 6. Thí nghiệm bổ sung (notebook 05)

Notebook `05_thi_nghiem_bo_sung` dùng cùng dữ liệu với notebook 04. Kết quả lưu ở `<thư mục dữ liệu>/thi_nghiem_bo_sung/<run>/`.

Phần 10 (đánh giá thử dataset khác) chạy ba mô hình đã chốt, không huấn luyện lại, trên bộ NF-CSE-CIC-IDS2018-v3 (lấy mẫu 2.000.000 flow Benign và 500.000 flow tấn công). Notebook tự tìm file CSV của bộ này trong `MyDrive`; nếu không có file thì bỏ qua phần này. Đây chỉ là đánh giá thử, mô hình không được tối ưu cho bộ dữ liệu này.
