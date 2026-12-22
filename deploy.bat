@echo off
cd /d %~dp0
if not exist node_modules call npm install
echo.
echo If your browser opens, click Allow to log in to Cloudflare.
echo.
call npx wrangler deploy
echo.
echo Done. Your link is printed above (https://plan-notes.YOUR-NAME.workers.dev)
pause
