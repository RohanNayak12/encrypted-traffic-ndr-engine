# Hybrid Encrypted-Traffic NDR & Runtime AppSec Detection Engine

A containerized **Layer-4 to Layer-7 Network Detection & Response (NDR) and Runtime AppSec** pipeline combining **Zeek (`JA4` / `JA4H`)**, **Suricata 8.0.8 (ET Open)**, **DuckDB SQL correlation**, and **Python statistical detectors**.

Built to solve two real-world defensive blind spots:
1. **Encrypted & Covert C2 Channels:** Detecting TLS C2 beaconing and DNS tunneling from metadata and handshake structure when payload inspection goes blind.
2. **Layer-7 API & Bot Abuse:** Catching spoofed-client scrapers, credential stuffing, BOLA/IDOR enumeration, and double-encoded web attacks against **OWASP Juice Shop** using **`JA4H` HTTP client fingerprinting** rather than brittle IP rate limits.

---

## Architecture

```text
[Labeled Malware & Benign PCAPs]         [OWASP Juice Shop + tcpdump Sidecar]
               │                                           │
               └─────────────────────┬─────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────┐
            │     Dockerized Hybrid Telemetry Sensors         │
            │  • Zeek + FoxIO JA4/JA4H (JSON protocol logs)   │
            │  • Suricata 8.0.8 ET Open (eve.json alerts)     │
            └────────────────────────┬────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────┐
            │        Python Statistical & Layer-7 Engines     │
            │  • ndr_engine.py    (Beaconing, DNS, TLS/JA4)   │
            │  • appsec_engine.py (JA4H Spoofing, BOLA, WAF)  │
            └────────────────────────┬────────────────────────┘
                                     ▼
            ┌─────────────────────────────────────────────────┐
            │   DuckDB Cross-Engine Correlation & CIM Feed    │
            │  • hunt_duckdb.py   (Multi-detector triage)     │
            │  • Splunk CIM-ready JSONL alerts + STRIDE/CI    │
            └─────────────────────────────────────────────────┘