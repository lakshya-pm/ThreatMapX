@echo off
:: Serves the globe at http://localhost:4200/wallpaper/ for a live wallpaper app.
:: Run "npm run build" once before the first use. Needs Python.
title ThreatMapX wallpaper
cd /d "%~dp0"
if not exist "out\wallpaper\index.html" (
    echo The dashboard has not been built yet. Run "npm ci" and "npm run build" in this folder first.
    pause
    exit /b 1
)
python -m http.server 4200 --bind 127.0.0.1 --directory out
