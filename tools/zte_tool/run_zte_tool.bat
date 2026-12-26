@echo off
title DOCARA ZTE Config Tool
cd /d "%~dp0"
python -c "import Cryptodome" 2>nul
if errorlevel 1 (
    echo Installing pycryptodomex...
    pip install -r requirements.txt
)
python docara_zte_tool.py
pause
