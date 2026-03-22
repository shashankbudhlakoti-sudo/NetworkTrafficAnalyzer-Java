package com.networkanalyzer.report;

import com.networkanalyzer.model.Alert;
import com.networkanalyzer.model.Packet;
import java.util.*;

public class ReportGenerator {

    public static void generateReport(List<Packet> packets, List<Alert> alerts,
                                       Map<String, Long> protocolStats,
                                       Map<String, Integer> topTalkers) {
        System.out.println("\n");
        System.out.println("╔════════════════════════════════════════════════════╗");
        System.out.println("║        NETWORK TRAFFIC ANALYSIS REPORT            ║");
        System.out.println("╚════════════════════════════════════════════════════╝");

        // Summary
        long suspicious = packets.stream().filter(Packet::isSuspicious).count();
        System.out.println("\n[ SUMMARY ]");
        System.out.println("  Total Packets Analyzed : " + packets.size());
        System.out.println("  Suspicious Packets     : " + suspicious);
        System.out.println("  Alerts Generated       : " + alerts.size());

        // Alert breakdown
        long critical = alerts.stream().filter(a -> a.getSeverity() == Alert.Severity.CRITICAL).count();
        long high = alerts.stream().filter(a -> a.getSeverity() == Alert.Severity.HIGH).count();
        long medium = alerts.stream().filter(a -> a.getSeverity() == Alert.Severity.MEDIUM).count();

        System.out.println("\n[ ALERT SEVERITY BREAKDOWN ]");
        System.out.println("  CRITICAL : " + critical + " " + repeat("*", (int) critical));
        System.out.println("  HIGH     : " + high + " " + repeat("*", (int) high));
        System.out.println("  MEDIUM   : " + medium + " " + repeat("*", (int) medium));

        // Protocol stats
        System.out.println("\n[ PROTOCOL DISTRIBUTION ]");
        protocolStats.forEach((proto, count) ->
            System.out.printf("  %-10s : %d packets%n", proto, count));

        // Top talkers
        System.out.println("\n[ TOP TALKERS (by packet count) ]");
        topTalkers.forEach((ip, count) ->
            System.out.printf("  %-20s : %d packets%n", ip, count));

        // Alert details
        System.out.println("\n[ DETAILED ALERTS ]");
        if (alerts.isEmpty()) {
            System.out.println("  No alerts generated.");
        } else {
            alerts.forEach(a -> System.out.println("  >> " + a));
        }

        // Unique attack types
        System.out.println("\n[ ATTACK TYPES DETECTED ]");
        alerts.stream().map(Alert::getType).distinct()
            .forEach(type -> System.out.println("  - " + type));

        System.out.println("\n╔════════════════════════════════════════════════════╗");
        System.out.println("║              END OF REPORT                        ║");
        System.out.println("╚════════════════════════════════════════════════════╝");
    }

    private static String repeat(String s, int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(n, 20); i++) sb.append(s);
        return sb.toString();
    }
}
