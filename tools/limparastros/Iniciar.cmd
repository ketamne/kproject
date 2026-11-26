@echo off
setlocal
if not exist "%~dp0src\Terminal.ps1" (
    echo Interface nao encontrada. Mantenha este arquivo na pasta do LimpaRastros.
    pause
    exit /b 1
)
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0src\Terminal.ps1" %*
if errorlevel 1 (
    echo.
    echo Nao foi possivel iniciar a interface. Confira a mensagem acima.
    pause
    exit /b 1
)
endlocal
