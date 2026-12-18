@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not defined PORT set "PORT=8571"
if not exist ctyun-dashboard.exe (
    go build -trimpath -o ctyun-dashboard.exe ./cmd/ctyun-dashboard
    if errorlevel 1 (
        echo 构建失败，请检查 Go 1.25 或更高版本是否可用。
        pause
        exit /b 1
    )
)
echo 控制台 http://127.0.0.1:%PORT%
ctyun-dashboard.exe
pause
