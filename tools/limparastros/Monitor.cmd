@echo off
setlocal
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0src\Monitor.ps1" %*
if errorlevel 1 (
    echo Falha ao abrir o monitor. Confira a mensagem acima.
    pause
    exit /b 1
)
