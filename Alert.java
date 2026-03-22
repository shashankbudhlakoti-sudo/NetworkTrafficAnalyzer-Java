package com.networkanalyzer.model;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public class Alert {
    public enum Severity { LOW, MEDIUM, HIGH, CRITICAL }

    private String type;
    private String description;
    private String sourceIP;
    private Severity severity;
    private LocalDateTime timestamp;

    public Alert(String type, String description, String sourceIP, Severity severity) {
        this.type = type;
        this.description = description;
        this.sourceIP = sourceIP;
        this.severity = severity;
        this.timestamp = LocalDateTime.now();
    }

    @Override
    public String toString() {
        return String.format("[%s] [%s] %s - %s (Source: %s)",
            timestamp.format(DateTimeFormatter.ofPattern("HH:mm:ss")),
            severity, type, description, sourceIP);
    }

    public Severity getSeverity() { return severity; }
    public String getType() { return type; }
    public String getSourceIP() { return sourceIP; }
    public String getDescription() { return description; }
}
