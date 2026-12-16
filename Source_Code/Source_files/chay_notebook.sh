#!/usr/bin/env bash
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo "[1/3] Tạo môi trường Python riêng (.venv) - chỉ lần đầu..."
  python3 -m venv .venv || { echo "Không tìm thấy python3 (cần Python 3.10+)"; exit 1; }
fi
echo "[2/3] Cài thư viện và tải dữ liệu (lần đầu mất vài phút)..."
.venv/bin/python -m pip install -q --disable-pip-version-check -r ../requirements.txt || exit 1
.venv/bin/python tai_du_lieu.py || exit 1
echo "[3/3] Mở Jupyter tại thư mục notebooks (Ctrl+C để tắt)"
.venv/bin/python -m jupyter notebook --notebook-dir=notebooks
