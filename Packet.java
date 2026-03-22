package com.networkanalyzer.model;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Represents a captured network packet
 */
public class Packet {
    private String sourceIP;
    private String destIP;
    private int sourcePort;
    private int destPort;
    private String protocol;    // TCP, UDP, HTTP, HTTPS, DNS, FTP
    private int size;           // bytes
    private String payload;
    private LocalDateTime timestamp;
    private String flags;       // SYN, ACK, FIN, RST
    private boolean suspicious;
    private String threatType;

    public Packet(String sourceIP, String destIP, int sourcePort, int destPort,
                  String protocol, int size, String payload, String flags) {
        this.sourceIP = sourceIP;
        this.destIP = destIP;
        this.sourcePort = sourcePort;
        this.destPort = destPort;
        this.protocol = protocol;
        this.size = size;
        this.payload = payload;
        this.flags = flags;
        this.timestamp = LocalDateTime.now();
        this.suspicious = false;
        this.threatType = "NONE";
    }

    // Getters & Setters
    public String getSourceIP() { return sourceIP; }
    public String getDestIP() { return destIP; }
    public int getSourcePort() { return sourcePort; }
    public int getDestPort() { return destPort; }
    public String getProtocol() { return protocol; }
    public int getSize() { return size; }
    public String getPayload() { return payload; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public String getFlags() { return flags; }
    public boolean isSuspicious() { return suspicious; }
    public String getThreatType() { return threatType; }
    public void setSuspicious(boolean suspicious) { this.suspicious = suspicious; }
    public void setThreatType(String threatType) { this.threatType = threatType; }

    @Override
    public String toString() {
        String time = timestamp.format(DateTimeFormatter.ofPattern("HH:mm:ss"));
        String flag = suspicious ? " ⚠️ [" + threatType + "]" : "";
        return String.format("[%s] %s:%d → %s:%d | %s | %d bytes | Flags: %s%s",
            time, sourceIP, sourcePort, destIP, destPort, protocol, size, flags, flag);
    }
}
