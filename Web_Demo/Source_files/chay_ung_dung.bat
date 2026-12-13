@echo off
chcp 65001 >nul
cd /d "%~dp0"
title Project 1 - Chuong trinh thu nghiem IDS
if not exist ".venv\Scripts\python.exe" (
  echo [1/3] Tao moi truong Python rieng cho chuong trinh ^(chi lan dau^)...
  py -3 -m venv .venv 2>nul || python -m venv .venv
  if not exist ".venv\Scripts\python.exe" (
    echo Khong tim thay Python. Hay cai Python 3.10+ tu python.org ^(tick "Add python.exe to PATH"^) roi chay lai.
    pause
    exit /b 1
  )
)
echo [2/3] Kiem tra thu vien ^(lan dau mat vai phut^)...
".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r "..\Configuration\requirements.txt"
if errorlevel 1 (
  echo Cai thu vien that bai. Kiem tra ket noi mang roi chay lai.
  pause
  exit /b 1
)
if not exist "%USERPROFILE%\.streamlit\credentials.toml" (
  mkdir "%USERPROFILE%\.streamlit" 2>nul
  (echo [general]& echo email = "") > "%USERPROFILE%\.streamlit\credentials.toml"
)
if not exist ".streamlit" mkdir ".streamlit"
copy /y "..\Configuration\config.toml" ".streamlit\config.toml" >nul
echo [3/3] Mo chuong trinh trong trinh duyet... ^(dong cua so nay de tat chuong trinh^)
".venv\Scripts\python.exe" -m streamlit run app.py
pause
