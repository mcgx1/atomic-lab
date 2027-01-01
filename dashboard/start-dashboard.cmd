@echo off
setlocal
rem Atomic-Lab C2 Console launcher — starts hidden local server if needed, then opens the HTTP URL (never open index.html directly).
powershell -NoProfile -WindowStyle Hidden -Command "$ErrorActionPreference='SilentlyContinue'; $p=Get-NetTCPConnection -LocalPort 3088 -State Listen -ErrorAction SilentlyContinue; if(-not $p){ Start-Process -FilePath 'node.exe' -ArgumentList 'Y:\do\atomic-lab\dashboard\server.mjs' -WorkingDirectory 'Y:\do\atomic-lab\dashboard' -WindowStyle Hidden }"
start "" "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --new-window --start-maximized --user-data-dir="Y:\do\atomic-lab\dashboard\.edge-profile" --no-first-run --no-default-browser-check "http://127.0.0.1:3088/?view=overview"
endlocal
