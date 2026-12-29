@echo off
setlocal

title NetPulse - Shutdown

echo.
echo ============================================================
echo                   NETPULSE SHUTDOWN
echo ============================================================
echo.

echo [NetPulse] Stopping PacketAnalyzer...

taskkill /IM packetanalyzer.exe /T /F >nul 2>&1

if errorlevel 1 (
    echo [INFO] PacketAnalyzer was not running.
) else (
    echo [OK] PacketAnalyzer stopped.
)

echo.

echo [NetPulse] Stopping Node.js backend...

taskkill /FI "WINDOWTITLE eq NetPulse Backend*" /T /F >nul 2>&1

echo [OK] Backend shutdown command sent.

echo.
echo ============================================================
echo                 NETPULSE STOPPED
echo ============================================================
echo.

pause

endlocal