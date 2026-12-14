import json
import re
import urllib.parse
from collections import Counter
from pathlib import Path

import pandas as pd

APPSEC_LOGS = Path("logs/appsec")
OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)

BROWSER_UA_TOKENS = ("mozilla/5.0", "chrome/", "safari/", "firefox/", "edg/")
AUTOMATED_UA_TOKENS = ("python", "curl", "wget", "sqlmap", "nikto", "gobuster", "ffuf", "httpx")

# JA4H format: <method:2><ver:2><cookie:c|n><referer:r|n><hdr_cnt:2><lang:4>_<hdr_hash>_<cookie_hash>
JA4H_RE = re.compile(
    r"^(?P<method>[a-z]{2})(?P<ver>\d{2})(?P<cookie>[cn])(?P<referer>[rn])"
    r"(?P<hdr_cnt>\d{2})(?P<lang>[a-z0-9]{4})_"
)

NUMERIC_ID_PATH_RE = re.compile(r"^(/api/[a-zA-Z0-9_-]+/)(\d+)(?:[/?#].*)?$")

SQLI_PATTERNS = re.compile(
    r"(?:'\s*(?:or|and)\s+[\w'\"]+\s*=\s*[\w'\"]+|union\s+(?:all\s+)?select\b|"
    r";\s*(?:drop|select|insert|update|delete)\b|--\s*$|/\*.*\*/|\bsleep\(\d+\))",
    re.IGNORECASE,
)
XSS_PATTERNS = re.compile(
    r"(?:<\s*script\b|onerror\s*=|onload\s*=|javascript\s*:|<\s*img\b[^>]+on\w+\s*=)",
    re.IGNORECASE,
)
TRAVERSAL_PATTERNS = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e%2f|%252e%252e|%00|/etc/passwd|/etc/shadow|"
    r"/\.env\b|/\.git/config\b|/server-status\b|package\.json\.bak)",
    re.IGNORECASE,
)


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


def parse_ja4h(ja4h: str) -> dict | None:
    if not isinstance(ja4h, str):
        return None
    m = JA4H_RE.match(ja4h.strip().lower())
    if not m:
        return None
    d = m.groupdict()
    d["hdr_cnt_int"] = int(d["hdr_cnt"])
    return d


def build_benign_ja4h_baseline(benign_http_path: Path) -> set[str]:
    df = load_jsonl(benign_http_path)
    if df.empty or "ja4h" not in df.columns:
        return set()
    return set(df["ja4h"].dropna().astype(str).unique())


# ---------------------------------------------------------------------------
# Detector 1: JA4H vs. User-Agent Spoofing (Bot Defense / Client Integrity)
# ---------------------------------------------------------------------------
def detect_ja4h_spoofing(
    http_df: pd.DataFrame, pcap_name: str, known_browser_ja4h: set[str]
) -> list[dict]:
    alerts = []
    if http_df.empty or "ja4h" not in http_df.columns:
        return alerts

    for col in ("id.orig_h", "id.resp_h", "id.resp_p", "user_agent", "uri"):
        if col not in http_df.columns:
            http_df[col] = ""

    df = http_df[http_df["ja4h"].notna()].copy()
    if df.empty:
        return alerts

    for (src, ja4h, ua), grp in df.groupby(["id.orig_h", "ja4h", "user_agent"]):
        ua_str = str(ua or "")
        ua_low = ua_str.lower()
        parsed = parse_ja4h(str(ja4h))
        if not parsed:
            continue

        # Ignore explicit scanner UAs (caught by payload/rate rules) — hunt stealthy spoofing
        if any(tok in ua_low for tok in AUTOMATED_UA_TOKENS):
            continue

        claims_browser = any(tok in ua_low for tok in BROWSER_UA_TOKENS)
        if not claims_browser:
            continue

        anomalies = []
        if parsed["lang"] == "0000":
            anomalies.append("missing_accept_language")
        if parsed["hdr_cnt_int"] <= 6:
            anomalies.append(f"minimal_header_count({parsed['hdr_cnt_int']})")
        if str(ja4h) not in known_browser_ja4h and parsed["cookie"] == "n" and parsed["referer"] == "n":
            anomalies.append("unseen_stateless_ja4h")

        # Real browsers send Accept-Language and >= 8 headers; scripts usually fail both
        if len(anomalies) >= 2:
            alerts.append({
                "pcap": pcap_name,
                "detector": "ja4h_ua_spoofing",
                "owasp_category": "API2:2023 / Automated Threats (OAT-008)",
                "mitre_technique": "T1071.001",
                "severity": "high",
                "src": src,
                "dest": str(grp["id.resp_h"].iloc[0]),
                "dest_port": int(grp["id.resp_p"].iloc[0] or 3000),
                "ja4h": str(ja4h),
                "user_agent": ua_str[:120],
                "evidence": {
                    "request_count": int(len(grp)),
                    "anomalies": anomalies,
                    "sample_uris": grp["uri"].dropna().astype(str).unique().tolist()[:3],
                },
            })
    return alerts


# ---------------------------------------------------------------------------
# Detector 2: JA4H-Grouped Auth Abuse & BOLA/IDOR Sequential Enumeration
# ---------------------------------------------------------------------------
def detect_fingerprint_api_abuse(http_df: pd.DataFrame, pcap_name: str) -> list[dict]:
    alerts = []
    if http_df.empty:
        return alerts

    for col in ("ts", "id.orig_h", "id.resp_h", "id.resp_p", "ja4h", "method", "uri", "status_code"):
        if col not in http_df.columns:
            http_df[col] = None

    df = http_df.copy()
    df["client_fp"] = df["ja4h"].fillna("unknown_ja4h").astype(str)

    for (src, fp), grp in df.groupby(["id.orig_h", "client_fp"]):
        grp = grp.sort_values("ts")
        uris = grp["uri"].dropna().astype(str).tolist()
        statuses = grp["status_code"].dropna().astype(int).tolist()

        # 2A. Credential Stuffing / Brute Force (Auth endpoint 401/403 burst by JA4H)
        auth_grp = grp[grp["uri"].astype(str).str.contains(r"/login|/auth|/signin|/token", case=False, regex=True)]
        if len(auth_grp) >= 8:
            auth_401 = int((auth_grp["status_code"] == 401).sum())
            fail_ratio = auth_401 / len(auth_grp)
            if auth_401 >= 6 and fail_ratio >= 0.60:
                alerts.append({
                    "pcap": pcap_name,
                    "detector": "ja4h_credential_stuffing",
                    "owasp_category": "API2:2023 Broken Authentication",
                    "mitre_technique": "T1110.004",
                    "severity": "high",
                    "src": src,
                    "dest": str(grp["id.resp_h"].iloc[0]),
                    "dest_port": int(grp["id.resp_p"].iloc[0] or 3000),
                    "ja4h": fp,
                    "evidence": {
                        "auth_attempts": int(len(auth_grp)),
                        "http_401_count": auth_401,
                        "failure_ratio": round(fail_ratio, 2),
                        "target_endpoints": auth_grp["uri"].dropna().astype(str).unique().tolist()[:3],
                    },
                })

        # 2B. BOLA / IDOR Sequential Object ID Enumeration grouped by JA4H
        endpoint_ids: dict[str, set[int]] = {}
        for u in uris:
            m = NUMERIC_ID_PATH_RE.match(u)
            if m:
                prefix, obj_id = m.group(1), int(m.group(2))
                endpoint_ids.setdefault(prefix, set()).add(obj_id)

        for prefix, ids in endpoint_ids.items():
            if len(ids) >= 10:
                sorted_ids = sorted(ids)
                # Check if IDs increment sequentially (step == 1 for >= 70% of transitions)
                diffs = [sorted_ids[i + 1] - sorted_ids[i] for i in range(len(sorted_ids) - 1)]
                seq_ratio = sum(1 for d in diffs if d == 1) / len(diffs)
                if seq_ratio >= 0.70:
                    alerts.append({
                        "pcap": pcap_name,
                        "detector": "bola_idor_enumeration",
                        "owasp_category": "API1:2023 Broken Object Level Authorization",
                        "mitre_technique": "T1087",
                        "severity": "high",
                        "src": src,
                        "dest": str(grp["id.resp_h"].iloc[0]),
                        "dest_port": int(grp["id.resp_p"].iloc[0] or 3000),
                        "ja4h": fp,
                        "evidence": {
                            "api_prefix": prefix,
                            "unique_object_ids": len(ids),
                            "id_range": f"{sorted_ids[0]}..{sorted_ids[-1]}",
                            "sequential_step_ratio": round(seq_ratio, 2),
                            "status_distribution": dict(Counter(statuses)),
                        },
                    })
    return alerts


# ---------------------------------------------------------------------------
# Detector 3: Layer-7 Injection & Traversal Payloads + Suricata Correlation
# ---------------------------------------------------------------------------
def detect_web_payload_attacks(
    http_df: pd.DataFrame, eve_path: Path, pcap_name: str
) -> list[dict]:
    alerts = []
    if not http_df.empty and "uri" in http_df.columns:
        for col in ("id.orig_h", "id.resp_h", "id.resp_p", "ja4h", "method", "user_agent"):
            if col not in http_df.columns:
                http_df[col] = ""

        buckets: dict[tuple[str, str], dict] = {}
        for _, row in http_df.iterrows():
            raw_uri = str(row.get("uri") or "")
            # Decode twice to catch double-URL-encoded traversal (%252f)
            decoded_once = urllib.parse.unquote(raw_uri)
            decoded_twice = urllib.parse.unquote(decoded_once)

            attack_type = None
            owasp_cat = None
            mitre_id = "T1190"

            if TRAVERSAL_PATTERNS.search(raw_uri) or TRAVERSAL_PATTERNS.search(decoded_twice):
                attack_type = "path_traversal_or_sensitive_file"
                owasp_cat = "A01:2021 Broken Access Control"
            elif SQLI_PATTERNS.search(decoded_twice):
                attack_type = "sql_injection_probe"
                owasp_cat = "A03:2021 Injection (SQLi)"
            elif XSS_PATTERNS.search(decoded_twice):
                attack_type = "xss_injection_probe"
                owasp_cat = "A03:2021 Injection (XSS)"

            if attack_type:
                key = (str(row.get("id.orig_h")), attack_type)
                entry = buckets.setdefault(key, {
                    "pcap": pcap_name,
                    "detector": attack_type,
                    "owasp_category": owasp_cat,
                    "mitre_technique": mitre_id,
                    "severity": "high",
                    "src": str(row.get("id.orig_h")),
                    "dest": str(row.get("id.resp_h")),
                    "dest_port": int(row.get("id.resp_p") or 3000),
                    "ja4h": str(row.get("ja4h") or ""),
                    "sample_payloads": [],
                    "count": 0,
                })
                entry["count"] += 1
                if len(entry["sample_payloads"]) < 3 and raw_uri not in entry["sample_payloads"]:
                    entry["sample_payloads"].append(raw_uri[:120])

        for entry in buckets.values():
            alerts.append({
                "pcap": entry["pcap"],
                "detector": entry["detector"],
                "owasp_category": entry["owasp_category"],
                "mitre_technique": entry["mitre_technique"],
                "severity": entry["severity"],
                "src": entry["src"],
                "dest": entry["dest"],
                "dest_port": entry["dest_port"],
                "ja4h": entry["ja4h"],
                "evidence": {
                    "matched_requests": entry["count"],
                    "sample_payloads": entry["sample_payloads"],
                },
            })

    # Correlate high-signal Suricata web signatures (exclude generic SURICATA decoder noise)
    if eve_path.exists():
        seen = set()
        with eve_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if '"event_type":"alert"' not in line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                sig = ev.get("alert", {}).get("signature", "")
                if sig.startswith(("SURICATA ", "ET INFO ")):
                    continue
                key = (ev.get("src_ip"), ev.get("dest_ip"), sig)
                if key in seen:
                    continue
                seen.add(key)
                alerts.append({
                    "pcap": pcap_name,
                    "detector": "suricata_waf_ids",
                    "owasp_category": "A03:2021 / A01:2021 Signature Match",
                    "mitre_technique": "T1190",
                    "severity": "high",
                    "src": ev.get("src_ip"),
                    "dest": ev.get("dest_ip"),
                    "dest_port": ev.get("dest_port"),
                    "signature": sig,
                    "evidence": {"category": ev.get("alert", {}).get("category")},
                })

    return alerts


def main():
    if not APPSEC_LOGS.exists():
        print(f"[!] {APPSEC_LOGS} not found. Run run_appsec_sensors.bat first.")
        return

    benign_http = APPSEC_LOGS / "benign_web" / "zeek" / "http.log"
    known_browser_ja4h = build_benign_ja4h_baseline(benign_http)
    print(f"Loaded {len(known_browser_ja4h)} benign browser JA4H fingerprints from benign_web.")

    (OUTPUT_DIR / "ja4h_baseline.json").write_text(
        json.dumps(sorted(known_browser_ja4h), indent=2), encoding="utf-8"
    )

    all_alerts = []
    summary_rows = []

    for zeek_dir in sorted(APPSEC_LOGS.rglob("zeek")):
        pcap_dir = zeek_dir.parent
        pcap_name = f"appsec/{pcap_dir.name}"
        truth = "benign" if "benign" in pcap_dir.name.lower() else "malicious"

        http_df = load_jsonl(zeek_dir / "http.log")
        eve_path = pcap_dir / "suricata" / "eve.json"

        a_spoof = detect_ja4h_spoofing(http_df, pcap_name, known_browser_ja4h)
        a_api = detect_fingerprint_api_abuse(http_df, pcap_name)
        a_web = detect_web_payload_attacks(http_df, eve_path, pcap_name)

        pcap_alerts = a_spoof + a_api + a_web
        all_alerts.extend(pcap_alerts)

        summary_rows.append({
            "pcap": pcap_name,
            "truth": truth,
            "pred": "malicious" if pcap_alerts else "benign",
            "ja4h_spoof": len(a_spoof),
            "api_abuse": len(a_api),
            "payload_waf": len(a_web),
            "total_alerts": len(pcap_alerts),
        })

    out_path = OUTPUT_DIR / "appsec_alerts.jsonl"
    with out_path.open("w", encoding="utf-8") as f:
        for a in all_alerts:
            f.write(json.dumps(a) + "\n")

    res_df = pd.DataFrame(summary_rows)
    print("\n=== Layer-7 AppSec Detection Summary ===")
    print(res_df.to_string(index=False))

    print("\n=== Detected AppSec & OWASP Findings ===")
    for a in all_alerts:
        print(
            f"  [{a['detector']:31s}] {a['pcap']} | {a['owasp_category']} | "
            f"ja4h={a.get('ja4h', 'n/a')} | {a['evidence']}"
        )
    print(f"\nSaved {len(all_alerts)} AppSec CIM alerts to {out_path}")


if __name__ == "__main__":
    main()