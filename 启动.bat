@echo off
chcp 65001 >nul
cd /d "%~dp0"

where docker >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Docker not found. Please install and start Docker Desktop first.
  pause
  exit /b 1
)

if not exist .env (
  copy .env.example .env >nul
  echo [INFO] .env created from .env.example.
  echo [INFO] Fill LLM_API_KEY in .env if needed, or configure it in the web settings after startup.
)

echo [INFO] Building and starting containers. First run may take several minutes...
docker compose up -d --build
if errorlevel 1 (
  echo [ERROR] docker compose failed. Check the messages above.
  pause
  exit /b 1
)

echo.
echo [DONE] Open http://127.0.0.1:12160 in your browser.
pause
