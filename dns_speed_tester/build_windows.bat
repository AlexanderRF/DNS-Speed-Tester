@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === DNS Speed Tester: сборка Windows EXE ===
where py >nul 2>nul
if errorlevel 1 (
  echo Не найден Python Launcher. Установите Python 3.11 x64 с python.org и повторите.
  pause
  exit /b 1
)
py -3.11 -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
pyinstaller --noconfirm --clean --windowed --onefile --name DNS_Speed_Tester main.py
if errorlevel 1 (
  echo Сборка завершилась с ошибкой.
  pause
  exit /b 1
)
echo.
echo ГОТОВО: dist\DNS_Speed_Tester.exe
pause
