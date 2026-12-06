@echo off
:: NetHawk launcher for Windows
:: Usage: nethawk net 192.168.1.10

setlocal
set SCRIPT_DIR=%~dp0
python "%SCRIPT_DIR%nethawk.py" %*
