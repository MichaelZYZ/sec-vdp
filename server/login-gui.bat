@echo off
chcp 65001 >nul
title SEC-VDP 受控登录器

if "%~1"=="" (
  echo 请指定平台，例如：login-gui.bat huoxian
  echo 支持：huoxian  vulbox  butian
  pause
  exit /b 1
)

echo ============================================================
echo   SEC-VDP 受控登录：%1
echo   即将打开官方登录页面，请用你自己的账号登录。
echo   账号密码只输入到官方页面，本工具不接触、不保存。
echo   登录完成后回到本窗口按回车，即可保存会话 Cookie。
echo ============================================================
echo.

node "%~dp0login-multi.mjs" %1

echo.
pause
