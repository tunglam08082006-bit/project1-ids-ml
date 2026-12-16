# Project I — Phân tích Network Flow ứng dụng học máy nhằm phát hiện và giảm thiểu cảnh báo sai

Sinh viên: Hoàng Tùng Lâm — MSSV 202416541
GVHD: Nguyễn Thị Thu Giang - Đại học Bách khoa Hà Nội

Đề tài phân loại từng bản ghi Network Flow là bình thường (Benign) hay tấn công (Attack) trên bộ dữ liệu NF-UNSW-NB15-v3, tập trung vào giảm cảnh báo sai và giải thích vì sao có cảnh báo. Mô hình chính là Decision Tree, Random Forest và XGBoost dùng để so sánh.

| Thư mục | Nội dung |
|---|---|
| [`Source_Code/`](Source_Code) | Mã tiền xử lý và các notebook huấn luyện, đánh giá, xuất mô hình (chạy trên máy hoặc Google Colab, dữ liệu đã chia sẵn) |
| [`Web_Demo/`](Web_Demo) | Chương trình demo chạy trên localhost (Streamlit), có sẵn mô hình và dữ liệu mẫu |

## Chạy nhanh chương trình demo

Cần Python 3.10 trở lên. Không cần tải bộ dữ liệu gốc.

```bash
git clone https://github.com/tunglam08082006-bit/project1-ids-ml.git
cd project1-ids-ml/Web_Demo/Source_files
```

- Windows: nháy đúp `chay_ung_dung.bat`
- macOS / Linux: `./chay_ung_dung.sh`

Trình duyệt sẽ mở http://localhost:8501.

## Chạy lại các notebook trên máy (không cần Colab)

Trong `Source_Code/Source_files`:

- Windows: nháy đúp `chay_notebook.bat`
- macOS / Linux: `./chay_notebook.sh`

Script cài thư viện, tải dữ liệu đã chia sẵn từ mục [Releases](https://github.com/tunglam08082006-bit/project1-ids-ml/releases/tag/du-lieu-v1) rồi mở Jupyter.

Hướng dẫn chi tiết xem [Web_Demo/README.md](Web_Demo/README.md), còn cách chạy lại thực nghiệm xem [Source_Code/README.md](Source_Code/README.md).

## Kết quả chính (test ngày 18/02/2015)

| Mô hình | Cảnh báo sai (FP) | Bỏ sót (FN) | Recall | F1 |
|---|---|---|---|---|
| Decision Tree (sau tối ưu) | 377 | 1.048 | 0,9905 | 0,9935 |
| Random Forest | 485 | 938 | 0,9915 | 0,9935 |
| XGBoost | 381 | 1.669 | 0,9849 | 0,9906 |
