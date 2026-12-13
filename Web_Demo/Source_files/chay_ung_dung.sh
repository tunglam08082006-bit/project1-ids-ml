#!/usr/bin/env bash
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo "[1/3] Tạo môi trường Python riêng (.venv) - chỉ lần đầu..."
  python3 -m venv .venv || { echo "Không tìm thấy python3 (cần Python 3.10+)"; exit 1; }
fi
echo "[2/3] Kiểm tra thư viện (lần đầu mất vài phút)..."
.venv/bin/python -m pip install -q --disable-pip-version-check -r ../Configuration/requirements.txt || exit 1
mkdir -p .streamlit && cp ../Configuration/config.toml .streamlit/config.toml
echo "[3/3] Mở chương trình tại http://localhost:8501 (Ctrl+C để tắt)"
.venv/bin/python -m streamlit run app.py
