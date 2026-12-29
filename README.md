# PacketAnalyzer – Network Security Monitoring System

PacketAnalyzer is a real-time network traffic monitoring and security threat detection system developed using C++, Node.js, JavaScript, HTML, CSS, and PostgreSQL.

The project captures and analyzes network traffic, monitors active network flows, detects suspicious activities, and generates security alerts through a live dashboard.

## Key Features

### 1. Network Packet Capture
- Captures network packets using Windows networking capabilities.
- Extracts packet information for further analysis.
- Supports simulated network traffic for testing.

### 2. Network Flow Tracking
- Groups packets into network flows using source IP, destination IP, source port, destination port, and protocol.
- Tracks flow statistics and activity.
- Monitors active network connections.

### 3. Anomaly Detection
- Monitors network traffic behaviour.
- Uses statistical analysis and Z-score-based detection to identify unusual traffic patterns.
- Generates alerts when suspicious traffic behaviour is detected.

### 4. Attack Detection
- Detects suspicious activities such as SYN floods and port scanning.
- Uses pattern matching to identify known suspicious traffic signatures.
- Correlates related security alerts to identify potential attack incidents.

### 5. Real-Time Dashboard
- Displays live network traffic statistics.
- Shows active network flows and packet logs.
- Displays security alerts and their severity.
- Provides incident monitoring and analytics.

### 6. Backend and Database Integration
- Node.js and Express backend for handling API requests.
- PostgreSQL database for storing network packets, flows, and security alerts.
- WebSocket communication for real-time dashboard updates.

## Technologies Used

| Component | Technologies |
|---|---|
| Core Engine | C++ |
| Backend | Node.js, Express.js |
| Frontend | HTML, CSS, JavaScript |
| Database | PostgreSQL |
| Communication | REST API, WebSocket |
| Packet Capture | Windows Winsock |

## Project Structure

```text
PacketAnalyzer/
│
├── Backend/
│   ├── server.js
│   ├── package.json
│   └── package-lock.json
│
├── main.cpp
├── capture.cpp
├── flow_tracker.cpp
├── flow_behavior_analyzer.cpp
├── anomaly_detector.cpp
├── attack_correlator.cpp
├── pattern_matcher.cpp
├── reporter.cpp
├── backend_client.cpp
├── simulator.cpp
│
├── dashboard.html
├── README.md
├── .gitignore
├── start_netpulse.bat
└── stop_netpulse.bat
```

## How to Run

### Prerequisites
- Windows
- MinGW / GCC C++ compiler
- Node.js and npm
- PostgreSQL

### 1. Configure the Backend

Navigate to the Backend directory:

```bash
cd Backend
npm install
```

Create a `.env` file inside the Backend directory and configure your PostgreSQL connection details:

```env
DB_HOST=127.0.0.1
DB_PORT=5432
DB_NAME=netpulse
DB_USER=postgres
DB_PASSWORD=your_password
```

### 2. Build the C++ Engine

From the main PacketAnalyzer directory, compile the project:

```bash
g++ main.cpp capture.cpp flow_tracker.cpp anomaly_detector.cpp pattern_matcher.cpp flow_behavior_analyzer.cpp reporter.cpp simulator.cpp backend_client.cpp -lws2_32 -o packetanalyzer.exe
```

### 3. Start the Application

Use the provided startup script:

```bash
start_netpulse.bat
```

The backend runs at:

```text
http://127.0.0.1:8080
```

WebSocket endpoint:

```text
ws://127.0.0.1:8080/ws
```

## Project Goal

The goal of PacketAnalyzer is to demonstrate how network traffic monitoring, statistical anomaly detection, attack identification, network flow analysis, and real-time visualization can be integrated into a single network security monitoring system.