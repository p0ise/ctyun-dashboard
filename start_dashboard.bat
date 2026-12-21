@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
pushd "%~dp0" || exit /b 1
set "program=ctyun-dashboard.exe"
if not defined PORT set "PORT=8571"
if exist "%program%" goto launch

echo 首次运行，正在编译 Go 版控制台…
go build -buildvcs=false -trimpath -o "%program%" ./cmd/ctyun-dashboard
if not errorlevel 1 goto launch
echo 无法编译，请确认已安装 Go 1.25 或更高版本。
set "result=1"
goto finish

:launch
setlocal EnableDelayedExpansion
echo 本机访问地址为 http://127.0.0.1:!PORT!
endlocal
".\%program%"
set "result=%errorlevel%"

:finish
popd
pause
exit /b %result%
