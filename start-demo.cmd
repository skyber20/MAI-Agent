@echo off
cd /d "%~dp0"
python -B local_demo.py --open
if errorlevel 1 pause
