package com.networkanalyzer;

import com.networkanalyzer.analyzer.TrafficAnalyzer;
import com.networkanalyzer.util.PacketSimulator;
import com.networkanalyzer.model.Packet;

/**
 * ================================================================
 * PROJECT 2: NETWORK TRAFFIC ANALYZER IN JAVA
 * ================================================================
 *
 * Features Implemented:
 * 1. ✅ Packet Capture Simulation
 * 2. ✅ Port Scan Detection
 * 3. ✅ DoS / DDoS Attack Detection
 * 4. ✅ SYN Flood Detection
 * 5. ✅ Malicious Payload Detection (SQLi, XSS)
 * 6. ✅ Dangerous Port Monitoring (Telnet, FTP, RDP)
 * 7. ✅ Protocol Distribution Analysis
 * 8. ✅ Top Talkers Report
 * 9. ✅ Complete Traffic Report
 *
 * Tools/Tech: Java, Pattern Matching, Traffic Analysis
 * ================================================================
 */
public class NetworkTrafficAnalyzer {

    public static void main(String[] args) throws InterruptedException {
        System.out.println("=================================================");
        System.out.println("   NETWORK TRAFFIC ANALYZER - JAVA PROJECT");
        System.out.println("=================================================\n");

        TrafficAnalyzer analyzer = new TrafficAnalyzer();

        System.out.println("📡 Starting packet capture simulation...\n");
        System.out.println("--- NORMAL TRAFFIC ---");

        // Simulate normal traffic
        for (int i = 0; i < 5; i++) analyzer.capturePacket(PacketSimulator.normalHTTPPacket());
        for (int i = 0; i < 4; i++) analyzer.capturePacket(PacketSimulator.normalHTTPSPacket());
        for (int i = 0; i < 3; i++) analyzer.capturePacket(PacketSimulator.normalDNSPacket());

        System.out.println("\n--- ATTACK SIMULATION 1: PORT SCAN ---");
        String portScanner = "45.33.32.156";
        for (Packet p : PacketSimulator.portScanPackets(portScanner)) {
            analyzer.capturePacket(p);
        }

        System.out.println("\n--- ATTACK SIMULATION 2: DoS ATTACK ---");
        String dosAttacker = "198.20.45.99";
        for (Packet p : PacketSimulator.dosAttackPackets(dosAttacker, 110)) {
            analyzer.capturePacket(p);
        }

        System.out.println("\n--- ATTACK SIMULATION 3: SQL INJECTION ---");
        analyzer.capturePacket(PacketSimulator.sqlInjectionPacket());

        System.out.println("\n--- ATTACK SIMULATION 4: XSS ATTACK ---");
        analyzer.capturePacket(PacketSimulator.xssAttackPacket());

        System.out.println("\n--- ATTACK SIMULATION 5: DANGEROUS PORT ACCESS ---");
        analyzer.capturePacket(PacketSimulator.telnetPacket());
        analyzer.capturePacket(PacketSimulator.ftpPacket());

        // Final report
        analyzer.generateReport();
    }
}
