@echo off
setlocal

title NetPulse - Startup

echo.
echo ============================================================
echo                    NETPULSE STARTUP
echo ============================================================
echo.

REM ============================================================
REM PROJECT PATH
REM ============================================================

set "PROJECT_DIR=%~dp0"
set "BACKEND_DIR=%PROJECT_DIR%Backend"
set "PACKET_ANALYZER=%PROJECT_DIR%packetanalyzer.exe"

echo [NetPulse] Project directory:
echo %PROJECT_DIR%
echo.

REM ============================================================
REM CHECK NODE.JS
REM ============================================================

echo [1/5] Checking Node.js...

where node >nul 2>&1

if errorlevel 1 (
    echo.
    echo [ERROR] Node.js was not found.
    echo Please install Node.js and try again.
    echo.
    pause
    exit /b 1
)

for /f "tokens=*" %%A in ('node --version') do (
    echo [OK] Node.js %%A detected.
)

echo.

REM ============================================================
REM CHECK BACKEND
REM ============================================================

echo [2/5] Checking backend files...

if not exist "%BACKEND_DIR%\server.js" (
    echo.
    echo [ERROR] Backend server.js was not found.
    echo Expected:
    echo %BACKEND_DIR%\server.js
    echo.
    pause
    exit /b 1
)

echo [OK] Backend server.js found.
echo.

REM ============================================================
REM CHECK PACKET ANALYZER
REM ============================================================

echo [3/5] Checking PacketAnalyzer executable...

if not exist "%PACKET_ANALYZER%" (
    echo.
    echo [ERROR] packetanalyzer.exe was not found.
    echo.
    echo Please compile the project first using:
    echo.
    echo g++ main.cpp capture.cpp flow_tracker.cpp anomaly_detector.cpp pattern_matcher.cpp flow_behavior_analyzer.cpp reporter.cpp simulator.cpp backend_client.cpp -lws2_32 -o packetanalyzer.exe
    echo.
    pause
    exit /b 1
)

echo [OK] packetanalyzer.exe found.
echo.

REM ============================================================
REM CHECK POSTGRESQL
REM ============================================================

echo [4/5] Checking PostgreSQL...

powershell -NoProfile -Command ^
    "$client = New-Object System.Net.Sockets.TcpClient; try { $client.Connect('127.0.0.1',5432); $client.Close(); exit 0 } catch { exit 1 }"

if errorlevel 1 (
    echo.
    echo [WARNING] PostgreSQL does not appear to be running.
    echo.
    echo NetPulse requires PostgreSQL for database storage.
    echo Please start PostgreSQL and then run this script again.
    echo.
    pause
    exit /b 1
)

echo [OK] PostgreSQL is reachable on port 5432.
echo.

REM ============================================================
REM START BACKEND
REM ============================================================

echo [5/5] Starting NetPulse backend...
echo.

start "NetPulse Backend" cmd /k "cd /d ""%BACKEND_DIR%"" && node server.js"

echo [NetPulse] Backend process started.
echo.
echo [NetPulse] Waiting for backend to initialize...
timeout /t 4 /nobreak >nul

REM ============================================================
REM CHECK BACKEND HTTP SERVER
REM ============================================================

echo [NetPulse] Checking backend HTTP server...

powershell -NoProfile -Command ^
    "try { $response = Invoke-WebRequest -Uri 'http://127.0.0.1:8080/api/status' -UseBasicParsing -TimeoutSec 3; if ($response.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }"

if errorlevel 1 (
    echo.
    echo [WARNING] Backend did not respond on port 8080.
    echo.
    echo Please check the "NetPulse Backend" window for errors.
    echo.
    pause
    exit /b 1
)

echo [OK] Backend HTTP server is running.
echo.

REM ============================================================
REM START PACKET ANALYZER
REM ============================================================

echo ============================================================
echo                  NETPULSE IS READY
echo ============================================================
echo.
echo Backend:
echo http://127.0.0.1:8080
echo.
echo WebSocket:
echo ws://127.0.0.1:8080/ws
echo.
echo PostgreSQL:
echo 127.0.0.1:5432
echo.
echo Starting PacketAnalyzer...
echo.

start "NetPulse PacketAnalyzer" cmd /k "cd /d ""%PROJECT_DIR%"" && packetanalyzer.exe"

echo.
echo ============================================================
echo              NETPULSE STARTUP COMPLETE
echo ============================================================
echo.
echo Backend and PacketAnalyzer have been started.
echo.
echo You can close this window.
echo ============================================================
echo.

timeout /t 5 /nobreak >nul

endlocal
exit /b 0