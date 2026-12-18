@echo off
rem ecu-hex-tools - Developer: Zeraig Amine
setlocal
python "%~dp0ecu_hex_tools.py" %*
exit /b %ERRORLEVEL%
