package com.networkanalyzer.capture;

import com.networkanalyzer.model.Packet;
import java.util.*;

/**
 * PACKET SIMULATOR
 * Simulates real network traffic (normal + attack traffic)
 * In real deployment, replace with pcap4j or raw socket capture
 */
public class PacketSimulator {

    private static final Random rand = new Random();
    private static int packetId = 1;

    private static final String[] NORMAL_IPS = {
        "192.168.1.10", "192.168.1.20", "192.168.1.30",
        "10.0.0.5", "10.0.0.15", "172.16.0.5"
    };

    private static final String[] EXTERNAL_IPS = {
        "8.8.8.8", "1.1.1.1", "142.250.80.46", "151.101.1.1"
    };

    private static final String[] ATTACK_IPS = {
        "45.33.32.156", "192.241.235.20", "104.21.6.220", "91.108.4.1"
    };

    public static List<Packet> simulateNormalTraffic(int count) {
        List<Packet> packets = new ArrayList<>();
        String[] protocols = {"HTTP", "HTTPS", "DNS", "TCP", "UDP"};
        String[] flags = {"SYN", "ACK", "SYN-ACK", "FIN", "PSH-ACK"};

        for (int i = 0; i < count; i++) {
            String src = NORMAL_IPS[rand.nextInt(NORMAL_IPS.length)];
            String dst = EXTERNAL_IPS[rand.nextInt(EXTERNAL_IPS.length)];
            String proto = protocols[rand.nextInt(protocols.length)];
            int dstPort = proto.equals("HTTP") ? 80 : proto.equals("HTTPS") ? 443 :
                          proto.equals("DNS") ? 53 : (1024 + rand.nextInt(60000));

            packets.add(new Packet(packetId++, src, dst,
                1024 + rand.nextInt(60000), dstPort,
                proto, 64 + rand.nextInt(1400),
                "Normal traffic", flags[rand.nextInt(flags.length)]));
        }
        return packets;
    }

    public static List<Packet> simulatePortScan() {
        List<Packet> packets = new ArrayList<>();
        String attackerIP = ATTACK_IPS[0];
        String victimIP = "192.168.1.100";

        System.out.println("\n[SIMULATOR] Generating PORT SCAN attack from " + attackerIP);
        for (int port = 1; port <= 100; port++) {
            packets.add(new Packet(packetId++, attackerIP, victimIP,
                rand.nextInt(60000), port, "TCP", 40, "Port scan probe", "SYN"));
        }
        return packets;
    }

    public static List<Packet> simulateDDoS() {
        List<Packet> packets = new ArrayList<>();
        String victimIP = "192.168.1.100";

        System.out.println("[SIMULATOR] Generating DDoS FLOOD attack...");
        for (int i = 0; i < 200; i++) {
            String fakeIP = (rand.nextInt(255)+1)+"."+(rand.nextInt(255)+1)+
                            "."+(rand.nextInt(255)+1)+"."+(rand.nextInt(255)+1);
            packets.add(new Packet(packetId++, fakeIP, victimIP,
                rand.nextInt(60000), 80, "UDP",
                rand.nextInt(1400) + 100, "DDoS flood packet", "---"));
        }
        return packets;
    }

    public static List<Packet> simulateSQLInjection() {
        List<Packet> packets = new ArrayList<>();
        String attackerIP = ATTACK_IPS[1];

        System.out.println("[SIMULATOR] Generating SQL INJECTION attempt from " + attackerIP);
        String[] payloads = {
            "GET /login?user=admin'--&pass=x HTTP/1.1",
            "POST /search?q='; DROP TABLE users;--",
            "GET /user?id=1 UNION SELECT username,password FROM users--",
            "GET /page?id=1' OR '1'='1"
        };
        for (String payload : payloads) {
            packets.add(new Packet(packetId++, attackerIP, "192.168.1.100",
                rand.nextInt(60000), 80, "HTTP", payload.length(), payload, "PSH-ACK"));
        }
        return packets;
    }

    public static List<Packet> simulateBruteForce() {
        List<Packet> packets = new ArrayList<>();
        String attackerIP = ATTACK_IPS[2];

        System.out.println("[SIMULATOR] Generating BRUTE FORCE SSH attack from " + attackerIP);
        for (int i = 0; i < 50; i++) {
            packets.add(new Packet(packetId++, attackerIP, "192.168.1.100",
                rand.nextInt(60000), 22, "TCP",
                100 + rand.nextInt(50), "SSH login attempt #" + i, "PSH-ACK"));
        }
        return packets;
    }
}
