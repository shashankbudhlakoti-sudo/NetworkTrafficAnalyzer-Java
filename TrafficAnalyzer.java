package com.networkanalyzer.analyzer;

import com.networkanalyzer.model.Packet;
import java.util.*;

/**
 * Main Traffic Analyzer - Captures, Analyzes and Reports
 */
public class TrafficAnalyzer {

    private List<Packet> capturedPackets = new ArrayList<>();
    private List<Packet> suspiciousPackets = new ArrayList<>();
    private ThreatDetector detector = new ThreatDetector();
    private Map<String, Integer> protocolStats = new HashMap<>();
    private int totalBytesTransferred = 0;

    // Capture and analyze a packet
    public void capturePacket(Packet packet) {
        // Run threat detection
        Packet analyzedPacket = detector.analyze(packet);

        capturedPackets.add(analyzedPacket);
        totalBytesTransferred += packet.getSize();

        // Update protocol stats
        protocolStats.merge(packet.getProtocol(), 1, Integer::sum);

        // Log suspicious packets
        if (analyzedPacket.isSuspicious()) {
            suspiciousPackets.add(analyzedPacket);
            System.out.println("🚨 THREAT DETECTED: " + analyzedPacket);
        } else {
            System.out.println("✅ Normal: " + analyzedPacket);
        }
    }

    // Generate complete traffic report
    public void generateReport() {
        System.out.println("\n");
        System.out.println("╔══════════════════════════════════════════════════╗");
        System.out.println("║         NETWORK TRAFFIC ANALYSIS REPORT          ║");
        System.out.println("╚══════════════════════════════════════════════════╝");

        System.out.println("\n📊 TRAFFIC SUMMARY:");
        System.out.println("  Total Packets Captured : " + capturedPackets.size());
        System.out.println("  Suspicious Packets     : " + suspiciousPackets.size());
        System.out.println("  Normal Packets         : " + (capturedPackets.size() - suspiciousPackets.size()));
        System.out.println("  Total Data Transferred : " + formatBytes(totalBytesTransferred));
        System.out.printf("  Threat Rate            : %.1f%%%n",
            (double) suspiciousPackets.size() / capturedPackets.size() * 100);

        System.out.println("\n📡 PROTOCOL DISTRIBUTION:");
        protocolStats.entrySet().stream()
            .sorted((a, b) -> b.getValue() - a.getValue())
            .forEach(entry -> {
                int count = entry.getValue();
                int barLength = (count * 20) / capturedPackets.size();
                String bar = "█".repeat(Math.max(1, barLength));
                System.out.printf("  %-8s %s %d packets%n", entry.getKey(), bar, count);
            });

        System.out.println("\n🚨 THREAT SUMMARY:");
        Map<String, Integer> threatCounts = new HashMap<>();
        for (Packet p : suspiciousPackets) {
            threatCounts.merge(p.getThreatType(), 1, Integer::sum);
        }
        if (threatCounts.isEmpty()) {
            System.out.println("  No threats detected! ✅");
        } else {
            threatCounts.forEach((threat, count) ->
                System.out.println("  [" + threat + "] : " + count + " incidents"));
        }

        System.out.println("\n🌐 TOP TALKERS (Most Active IPs):");
        detector.getPacketCountPerIP().entrySet().stream()
            .sorted((a, b) -> b.getValue() - a.getValue())
            .limit(5)
            .forEach(entry ->
                System.out.println("  " + entry.getKey() + " → " + entry.getValue() + " packets"));

        if (!suspiciousPackets.isEmpty()) {
            System.out.println("\n⚠️  SUSPICIOUS PACKET DETAILS:");
            suspiciousPackets.forEach(p -> System.out.println("  " + p));
        }

        System.out.println("\n═══════════════════════════════════════════════════");
        System.out.println("  Report generated. Stay Secure! 🔒");
        System.out.println("═══════════════════════════════════════════════════\n");
    }

    private String formatBytes(int bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        return String.format("%.1f MB", bytes / (1024.0 * 1024));
    }
}
