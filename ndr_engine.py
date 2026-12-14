import ipaddress
import json
import math
import re
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import tldextract

LOGS_ROOT = Path("logs")
OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

EXTRACT_TLD = tldextract.TLDExtract(suffix_list_urls=())

IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
IGNORED_BEACON_PORTS = {53, 67, 68, 123, 137, 138, 1900, 5353, 5355, 546, 547}
HIGH_RISK_QTYPES = {"TXT", "NULL", "CNAME", "MX", "KEY", "PRIVATE", "SRV"}


def load_jsonl(path: Path) -> pd.DataFrame:
    if not path.exists() or path.stat().st_size == 0:
        return pd.DataFrame()
    rows = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return pd.DataFrame(rows)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_private_or_special_ip(ip: str) -> bool:
    if not isinstance(ip, str):
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_multicast
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return True


def split_domain(q: str) -> tuple[str, str]:
    ext = EXTRACT_TLD(q)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}", ext.subdomain
    # Handle non-ICANN / custom lab TLDs (e.g., *.pirate.sea)
    labels = [p for p in q.split(".") if p]
    if len(labels) < 3:
        return q, ""
    return ".".join(labels[-2:]), ".".join(labels[:-2])


# ---------------------------------------------------------------------------
# Detector 1: C2 Beaconing (Robust Median / Normalized-IQR Jitter — RITA Style)
# ---------------------------------------------------------------------------
def detect_beaconing(conn_df: pd.DataFrame, pcap_name: str) -> tuple[list[dict], int]:
    alerts = []
    if conn_df.empty:
        return alerts, 0

    for col in ("ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto"):
        if col not in conn_df.columns:
            return alerts, 0

    df = conn_df[conn_df["proto"] == "tcp"].copy()
    if df.empty:
        return alerts, 0

    df = df[~df["id.resp_p"].isin(IGNORED_BEACON_PORTS)]
    if df.empty:
        return alerts, 0

    # Hunt outbound C2 to external IPs (skip internal AD/SMB/local chatter)
    ext_mask = ~df["id.resp_h"].astype(str).apply(is_private_or_special_ip).astype(bool)
    df = df[ext_mask]
    if df.empty:
        return alerts, 0

    grouped = df.groupby(["id.orig_h", "id.resp_h", "id.resp_p"])
    total_entities = grouped.ngroups

    for (src, dst, dport), grp in grouped:
        ts = np.sort(grp["ts"].dropna().astype(float).values)
        if len(ts) < 15:
            continue

        # Drop sub-second burst connections so page-load multiplexing is ignored
        iats = np.diff(ts)
        iats = iats[iats >= 0.5]
        if len(iats) < 12:
            continue

        med_iat = float(np.median(iats))
        q25, q75 = np.percentile(iats, [25, 75])
        iqr = float(q75 - q25)
        norm_iqr = iqr / med_iat if med_iat > 0 else 999.0
        span_sec = float(ts[-1] - ts[0])

        # Tight periodic cadence over >= 2 minutes (resistant to offline sleep gaps)
        if med_iat >= 5.0 and span_sec >= 120.0 and norm_iqr <= 0.25:
            alerts.append({
                "pcap": pcap_name,
                "detector": "c2_beaconing",
                "mitre_technique": "T1071.001",
                "severity": "high" if norm_iqr <= 0.10 else "medium",
                "src": src,
                "dest": dst,
                "dest_port": int(dport),
                "evidence": {
                    "connections": int(len(ts)),
                    "median_iat_sec": round(med_iat, 2),
                    "iqr_sec": round(iqr, 2),
                    "norm_iqr": round(norm_iqr, 4),
                    "duration_span_sec": round(span_sec, 1),
                },
            })
    return alerts, total_entities


# ---------------------------------------------------------------------------
# Detector 2: DNS Tunneling (Shannon Entropy + Unique Ratio + Record Types)
# ---------------------------------------------------------------------------
def detect_dns_tunneling(dns_df: pd.DataFrame, pcap_name: str) -> tuple[list[dict], int]:
    alerts = []
    if dns_df.empty or "query" not in dns_df.columns:
        return alerts, 0

    for col in ("id.orig_h", "id.resp_h", "qtype_name"):
        if col not in dns_df.columns:
            dns_df[col] = None

    records = []
    for _, row in dns_df.iterrows():
        q = str(row.get("query") or "").strip().lower().rstrip(".")
        if not q or q.endswith((".arpa", ".local", ".lan")):
            continue
        apex, sub = split_domain(q)
        if not sub:
            continue
        records.append({
            "src": row.get("id.orig_h"),
            "dest": row.get("id.resp_h"),
            "apex": apex,
            "sub": sub,
            "sub_len": len(sub),
            "entropy": shannon_entropy(sub),
            "qtype": str(row.get("qtype_name") or ""),
        })

    if not records:
        return alerts, 0

    rdf = pd.DataFrame(records)
    grouped = rdf.groupby(["src", "apex"])
    total_entities = grouped.ngroups

    for (src, apex), grp in grouped:
        q_count = len(grp)
        uniq_subs = grp["sub"].nunique()
        if q_count < 8 or uniq_subs < 5:
            continue

        avg_ent = float(grp["entropy"].mean())
        avg_len = float(grp["sub_len"].mean())
        uniq_ratio = uniq_subs / q_count
        risky_qtype_ratio = float(grp["qtype"].isin(HIGH_RISK_QTYPES).mean())

        # Require high unique-subdomain ratio to avoid repeated benign CDN lookups
        flagged = (
            (avg_ent >= 3.5 and avg_len >= 20 and uniq_ratio >= 0.50)
            or (avg_len >= 35 and uniq_ratio >= 0.55)
            or (avg_ent >= 3.0 and avg_len >= 12 and risky_qtype_ratio >= 0.50 and uniq_ratio >= 0.40)
        )
        if flagged:
            alerts.append({
                "pcap": pcap_name,
                "detector": "dns_tunneling",
                "mitre_technique": "T1071.004",
                "severity": "high",
                "src": src,
                "dest": str(grp["dest"].iloc[0]),
                "dest_port": 53,
                "domain": apex,
                "evidence": {
                    "query_count": int(q_count),
                    "unique_subdomains": int(uniq_subs),
                    "unique_ratio": round(uniq_ratio, 2),
                    "avg_entropy": round(avg_ent, 2),
                    "avg_subdomain_len": round(avg_len, 1),
                    "high_risk_qtype_ratio": round(risky_qtype_ratio, 2),
                },
            })
    return alerts, total_entities


# ---------------------------------------------------------------------------
# Detector 3: TLS / JA4+ Anomalies (Direct-to-IP / Self-Signed / Unseen JA4)
# ---------------------------------------------------------------------------
def build_ja4_baseline(baseline_ssl_path: Path) -> set[str]:
    df = load_jsonl(baseline_ssl_path)
    if df.empty or "ja4" not in df.columns:
        return set()
    return set(df["ja4"].dropna().astype(str).unique())


def detect_tls_anomalies(
    ssl_df: pd.DataFrame, pcap_name: str, known_good_ja4: set[str]
) -> tuple[list[dict], int]:
    alerts = []
    if ssl_df.empty:
        return alerts, 0

    for col in (
        "id.orig_h", "id.resp_h", "id.resp_p",
        "server_name", "ja4", "ja4s", "validation_status"
    ):
        if col not in ssl_df.columns:
            ssl_df[col] = None

    ext_mask = ~ssl_df["id.resp_h"].astype(str).apply(is_private_or_special_ip).astype(bool)
    df = ssl_df[ext_mask].copy()
    if df.empty:
        return alerts, 0

    grouped = df.groupby(["id.orig_h", "id.resp_h", "id.resp_p"])
    total_entities = grouped.ngroups

    for (src, dst, dport), grp in grouped:
        ja4_vals = grp["ja4"].dropna().astype(str).unique().tolist()
        sni_vals = grp["server_name"].dropna().astype(str).unique().tolist()
        val_statuses = grp["validation_status"].dropna().astype(str).str.lower().unique().tolist()
        conn_count = len(grp)

        missing_or_ip_sni = (len(sni_vals) == 0) or all(IPV4_RE.match(s) for s in sni_vals)
        self_signed = any(
            (("self signed" in s) or ("self-signed" in s))
            and ("in certificate chain" not in s)
            for s in val_statuses
        )
        unseen_ja4 = [j for j in ja4_vals if j not in known_good_ja4]

        reasons = []
        if missing_or_ip_sni:
            reasons.append("missing_or_ip_sni")
        if self_signed:
            reasons.append("self_signed_cert")
        if unseen_ja4 and (missing_or_ip_sni or self_signed):
            reasons.append("unseen_ja4_client")

        # Trigger only on strong C2 TLS indicators (ignore Zeek missing-CA-bundle noise)
        triggered = (
            (self_signed and (missing_or_ip_sni or bool(unseen_ja4)))
            or (missing_or_ip_sni and bool(unseen_ja4) and conn_count >= 3)
            or (missing_or_ip_sni and conn_count >= 5)
        )
        if triggered:
            alerts.append({
                "pcap": pcap_name,
                "detector": "tls_ja4_anomaly",
                "mitre_technique": "T1573.002",
                "severity": "high" if (self_signed and missing_or_ip_sni) else "medium",
                "src": src,
                "dest": dst,
                "dest_port": int(dport),
                "ja4": ja4_vals[:3],
                "sni": sni_vals[:3],
                "evidence": {
                    "tls_sessions": int(conn_count),
                    "reasons": reasons,
                    "validation_status": val_statuses[:2],
                },
            })
    return alerts, total_entities


# ---------------------------------------------------------------------------
# Engine 2 Correlation: Suricata Threat Alerts (Suppress Decoder & Info Noise)
# ---------------------------------------------------------------------------
def load_suricata_alerts(eve_path: Path, pcap_name: str) -> list[dict]:
    alerts = []
    if not eve_path.exists():
        return alerts

    seen = set()
    with eve_path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if '"event_type":"alert"' not in line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            alert = ev.get("alert", {})
            sig = alert.get("signature", "")
            sev = int(alert.get("severity", 3))

            # Suppress Suricata protocol-decoder anomalies & generic ET INFO chatter
            if sig.startswith("SURICATA "):
                continue
            if sig.startswith("ET INFO") and "port 443" not in sig.lower():
                continue

            key = (ev.get("src_ip"), ev.get("dest_ip"), ev.get("dest_port"), sig)
            if key in seen:
                continue
            seen.add(key)

            alerts.append({
                "pcap": pcap_name,
                "detector": "suricata_ids",
                "mitre_technique": "T1071",
                "severity": "high" if sev == 1 else ("medium" if sev == 2 else "low"),
                "src": ev.get("src_ip"),
                "dest": ev.get("dest_ip"),
                "dest_port": ev.get("dest_port"),
                "signature": sig,
                "evidence": {"suricata_severity": sev, "category": alert.get("category")},
            })
    return alerts


# ---------------------------------------------------------------------------
# Main Runner & Multi-Level Benchmark
# ---------------------------------------------------------------------------
def main():
    baseline_ssl = LOGS_ROOT / "benign" / "my_modern_baseline" / "zeek" / "ssl.log"
    known_good_ja4 = build_ja4_baseline(baseline_ssl)
    print(f"Loaded {len(known_good_ja4)} modern benign JA4 fingerprints from my_modern_baseline.")

    (OUTPUT_DIR / "ja4_baseline.json").write_text(
        json.dumps(sorted(known_good_ja4), indent=2), encoding="utf-8"
    )

    all_alerts = []
    summary_rows = []
    benign_entities_total = 0
    benign_entities_flagged = 0

    for zeek_dir in sorted(LOGS_ROOT.rglob("zeek")):
        pcap_dir = zeek_dir.parent
        rel = pcap_dir.relative_to(LOGS_ROOT)
        parts = rel.parts
        ground_truth = "benign" if parts[0] == "benign" else "malicious"
        pcap_name = "/".join(parts)

        conn_df = load_jsonl(zeek_dir / "conn.log")
        dns_df = load_jsonl(zeek_dir / "dns.log")
        ssl_df = load_jsonl(zeek_dir / "ssl.log")
        eve_path = pcap_dir / "suricata" / "eve.json"

        a_beacon, n_beacon = detect_beaconing(conn_df, pcap_name)
        a_dns, n_dns = detect_dns_tunneling(dns_df, pcap_name)
        a_tls, n_tls = detect_tls_anomalies(ssl_df, pcap_name, known_good_ja4)
        a_suri = load_suricata_alerts(eve_path, pcap_name)

        pcap_alerts = a_beacon + a_dns + a_tls + a_suri
        all_alerts.extend(pcap_alerts)

        if ground_truth == "benign":
            benign_entities_total += n_beacon + n_dns + n_tls
            flagged_keys = set()
            for a in pcap_alerts:
                flagged_keys.add((a.get("detector"), a.get("src"), a.get("dest"), a.get("domain")))
            benign_entities_flagged += len(flagged_keys)

        predicted = "malicious" if len(pcap_alerts) > 0 else "benign"
        summary_rows.append({
            "pcap": pcap_name,
            "truth": ground_truth,
            "pred": predicted,
            "beacon": len(a_beacon),
            "dns": len(a_dns),
            "tls_ja4": len(a_tls),
            "suricata": len(a_suri),
        })

    alert_file = OUTPUT_DIR / "ndr_alerts.jsonl"
    with alert_file.open("w", encoding="utf-8") as f:
        for a in all_alerts:
            f.write(json.dumps(a) + "\n")

    res_df = pd.DataFrame(summary_rows)
    print("\n=== Per-PCAP Detection Summary (v2 Tuned) ===")
    print(res_df.to_string(index=False))

    tp = int(((res_df["truth"] == "malicious") & (res_df["pred"] == "malicious")).sum())
    fn = int(((res_df["truth"] == "malicious") & (res_df["pred"] == "benign")).sum())
    fp = int(((res_df["truth"] == "benign") & (res_df["pred"] == "malicious")).sum())
    tn = int(((res_df["truth"] == "benign") & (res_df["pred"] == "benign")).sum())

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    pcap_fpr = fp / (fp + tn) if (fp + tn) else 0.0
    entity_fpr = benign_entities_flagged / benign_entities_total if benign_entities_total else 0.0

    print("\n=== Benchmark Metrics (v2 Tuned) ===")
    print(f"PCAP-Level:   TP={tp} FN={fn} FP={fp} TN={tn} | Precision={precision:.1%} | Recall={recall:.1%} | FPR={pcap_fpr:.1%}")
    print(f"Entity-Level: {benign_entities_flagged}/{benign_entities_total} benign entities flagged | Benign Entity FPR={entity_fpr:.2%}")
    print(f"\nSaved {len(all_alerts)} CIM-formatted alerts to {alert_file}")


    print("\n=== Malicious Python Detections (Encrypted Metadata Only) ===")
    py_mal = [a for a in all_alerts if a["detector"] != "suricata_ids" and not a["pcap"].startswith("benign/")]
    for a in py_mal:
        target = a.get("domain") or f"{a.get('dest')}:{a.get('dest_port')}"
        extra = f" | ja4={a['ja4'][0]}" if a.get("ja4") else ""
        print(f"  [{a['detector']:15s}] {a['pcap']} | {a['src']} -> {target}{extra} | {a['evidence']}")

    py_fp = [a for a in all_alerts if a["detector"] != "suricata_ids" and a["pcap"].startswith("benign/")]
    print(f"\n=== Remaining Benign False Positives ({len(py_fp)}) ===")
    for a in py_fp:
        target = a.get("domain") or f"{a.get('dest')}:{a.get('dest_port')}"
        print(f"  [{a['detector']:15s}] {a['pcap']} | {a['src']} -> {target} | {a['evidence']}")


if __name__ == "__main__":
    main()