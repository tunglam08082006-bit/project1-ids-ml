@echo off
chcp 65001 >nul
cd /d "%~dp0"
title Project 1 - Notebook
if not exist ".venv\Scripts\python.exe" (
  echo [1/3] Tao moi truong Python rieng ^(chi lan dau^)...
  py -3 -m venv .venv 2>nul || python -m venv .venv
  if not exist ".venv\Scripts\python.exe" (
    echo Khong tim thay Python. Hay cai Python 3.10+ tu python.org ^(tick "Add python.exe to PATH"^) roi chay lai.
    pause
    exit /b 1
  )
)
echo [2/3] Cai thu vien va tai du lieu ^(lan dau mat vai phut^)...
".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r "..\requirements.txt"
if errorlevel 1 (
  echo Cai thu vien that bai. Kiem tra ket noi mang roi chay lai.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" tai_du_lieu.py
if errorlevel 1 (
  pause
  exit /b 1
)
echo [3/3] Mo Jupyter trong trinh duyet... ^(dong cua so nay de tat^)
".venv\Scripts\python.exe" -m jupyter notebook --notebook-dir=notebooks
pause
