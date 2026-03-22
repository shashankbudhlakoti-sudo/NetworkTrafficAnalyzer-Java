# Network Traffic Analyzer - Java

## Project 8: Network Traffic Analysis
**Internship Project | Codec Technologies**

---

## Features
- **Packet Simulation** - Simulates TCP, UDP, HTTP, HTTPS, DNS traffic
- **Port Scan Detection** - Detects IPs scanning multiple ports
- **DDoS Detection** - Identifies flood attacks by packet volume threshold
- **SQL Injection Detection** - Analyzes HTTP payloads for injection patterns
- **Brute Force Detection** - SSH/RDP/FTP repeated connection detection
- **Suspicious Port Alerting** - Flags traffic to known malicious ports
- **Protocol Distribution Stats** - Breakdown of traffic by protocol
- **Top Talkers** - Most active source IPs
- **Full Report Generation** - Alert summary with severity levels

---

## Project Structure
```
NetworkTrafficAnalyzer/
  src/main/java/com/networkanalyzer/
    model/      - Packet.java, Alert.java
    capture/    - PacketSimulator.java
    analyzer/   - TrafficAnalyzer.java
    report/     - ReportGenerator.java
    NetworkTrafficAnalyzer.java (Main)
```

## How to Run
```bash
# Compile
javac -d out $(find src -name "*.java")

# Run
java -cp out com.networkanalyzer.NetworkTrafficAnalyzer
```

## Attack Types Detected
| Attack | Detection Method |
|---|---|
| Port Scan | >20 unique ports from single IP |
| DDoS Flood | >100 packets from single IP |
| Brute Force | >20 attempts on SSH/RDP/FTP port |
| SQL Injection | HTTP payload keyword matching |
| Suspicious Ports | Known malicious port list |

## Technologies
- Java (No external libraries)
- Pattern matching & traffic simulation
- Statistical analysis
