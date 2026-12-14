# STRIDE Threat Model — Hybrid NDR & Runtime AppSec Pipeline

## 1. System Architecture & Trust Boundaries

```text
[Untrusted PCAP / Live App Traffic]
       │
       ▼  ── Trust Boundary 1: Raw Packet Ingestion ──
[Dockerized Sensors: Zeek (JA4/JA4H) & Suricata]
       │  (Read-only /pcaps mount, checksums disabled, JSON log output)
       ▼  ── Trust Boundary 2: Structured Telemetry Storage ──
[logs/*.log & eve.json]
       │
       ▼  ── Trust Boundary 3: Analytics & Query Execution ──
[ndr_engine.py / appsec_engine.py / hunt_duckdb.py]
       │
       ▼  ── Trust Boundary 4: SIEM / Analyst Consumption ──
[CIM JSONL Alerts & DuckDB Reports]