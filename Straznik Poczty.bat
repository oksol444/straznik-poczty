@echo off
rem uruchomienie bez okna konsoli
cd /d "%~dp0"
start "" ".venv\Scripts\pythonw.exe" -m desktop
