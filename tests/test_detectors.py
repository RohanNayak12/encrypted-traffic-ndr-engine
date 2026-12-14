import pandas as pd
import pytest

from appsec_engine import (
    detect_fingerprint_api_abuse,
    detect_ja4h_spoofing,
    detect_web_payload_attacks,
    parse_ja4h,
)
from ndr_engine import (
    detect_beaconing,
    detect_dns_tunneling,
    detect_tls_anomalies,
    shannon_entropy,
)


# ---------------------------------------------------------------------------
# NDR Engine Unit & Regression Tests (ndr_engine.py)
# ---------------------------------------------------------------------------
def test_shannon_entropy_bounds():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaa") == 0.0
    assert shannon_entropy("abcdef0123456789") == pytest.approx(4.0, abs=1e-6)


def test_detect_beaconing_catches_periodic_c2_with_sleep_outlier():
    # 20 periodic callbacks ~900s apart plus one 4-hour offline sleep gap
    timestamps = [1000.0 + i * 900.0 for i in range(20)]
    timestamps.append(timestamps[-1] + 14400.0)
    conn_df = pd.DataFrame({
        "ts": timestamps,
        "id.orig_h": ["10.0.2.104"] * len(timestamps),
        "id.resp_h": ["200.57.183.176"] * len(timestamps),
        "id.resp_p": [443] * len(timestamps),
        "proto": ["tcp"] * len(timestamps),
    })

    alerts, total_entities = detect_beaconing(conn_df, "malicious/c2/dridex_test")
    assert total_entities == 1
    assert len(alerts) == 1
    assert alerts[0]["detector"] == "c2_beaconing"
    assert alerts[0]["mitre_technique"] == "T1071.001"
    assert alerts[0]["evidence"]["norm_iqr"] <= 0.05


def test_detect_beaconing_ignores_irregular_browsing():
    timestamps = [100.0, 102.0, 118.0, 195.0, 201.0, 480.0, 485.0, 910.0,
                  912.0, 1500.0, 1503.0, 2400.0, 2410.0, 3900.0, 3950.0]
    conn_df = pd.DataFrame({
        "ts": timestamps,
        "id.orig_h": ["10.0.2.15"] * len(timestamps),
        "id.resp_h": ["93.184.216.34"] * len(timestamps),
        "id.resp_p": [443] * len(timestamps),
        "proto": ["tcp"] * len(timestamps),
    })

    alerts, _ = detect_beaconing(conn_df, "benign/browsing_test")
    assert alerts == []


def test_detect_dns_tunneling_catches_custom_tld_and_ignores_cdn():
    # Malicious iodine-style high-length NULL queries on non-ICANN TLD
    mal_queries = [f"zi0{i}aa-encodedpayloadsegment{i:03d}xyz.pirate.sea" for i in range(15)]
    mal_df = pd.DataFrame({
        "id.orig_h": ["10.0.2.30"] * 15,
        "id.resp_h": ["8.8.8.8"] * 15,
        "query": mal_queries,
        "qtype_name": ["NULL"] * 15,
    })
    mal_alerts, _ = detect_dns_tunneling(mal_df, "malicious/dns_tunnel/iodine")
    assert len(mal_alerts) == 1
    assert mal_alerts[0]["domain"] == "pirate.sea"

    # Benign CDN reuse: high-entropy hostnames repeated across 30 A-record lookups
    cdn_hosts = ["d111111abcdef8.cloudfront.net", "d222222xyz9876.cloudfront.net"] * 15
    benign_df = pd.DataFrame({
        "id.orig_h": ["10.0.2.15"] * 30,
        "id.resp_h": ["8.8.8.8"] * 30,
        "query": cdn_hosts,
        "qtype_name": ["A"] * 30,
    })
    benign_alerts, _ = detect_dns_tunneling(benign_df, "benign/cdn_test")
    assert benign_alerts == []


def test_detect_tls_anomalies_distinguishes_leaf_self_signed_from_chain_ca():
    # Legacy 2017 root CA in chain should NOT fire false positive
    benign_ssl = pd.DataFrame({
        "id.orig_h": ["10.0.2.15"],
        "id.resp_h": ["52.85.174.15"],
        "id.resp_p": [443],
        "server_name": ["cdn.example.com"],
        "ja4": ["t12d1516h2_8daaf6152771_b186095e22b6"],
        "ja4s": ["t120200_c02f_2b729b4bf6f3"],
        "validation_status": ["self-signed certificate in certificate chain"],
    })
    benign_alerts, _ = detect_tls_anomalies(benign_ssl, "benign/chain_ca_test", set())
    assert benign_alerts == []

    # Direct-to-IP TLS with self-signed leaf cert and unseen JA4 MUST fire
    mal_ssl = pd.DataFrame({
        "id.orig_h": ["10.0.2.104"],
        "id.resp_h": ["200.57.183.176"],
        "id.resp_p": [443],
        "server_name": [None],
        "ja4": ["ts3i060000_691892c2c520_000000000000"],
        "ja4s": ["t120000_002f_000000000000"],
        "validation_status": ["self signed certificate"],
    })
    mal_alerts, _ = detect_tls_anomalies(mal_ssl, "malicious/c2/dridex", set())
    assert len(mal_alerts) == 1
    assert mal_alerts[0]["severity"] == "high"


# ---------------------------------------------------------------------------
# Layer-7 AppSec Engine Unit & Regression Tests (appsec_engine.py)
# ---------------------------------------------------------------------------
def test_parse_ja4h_extracts_header_and_language_signals():
    parsed = parse_ja4h("po11nn040000_a1b2c3d4e5f6_000000000000")
    assert parsed is not None
    assert parsed["method"] == "po"
    assert parsed["cookie"] == "n"
    assert parsed["hdr_cnt_int"] == 4
    assert parsed["lang"] == "0000"


def test_detect_ja4h_spoofing_flags_fake_chrome_script():
    real_browser_ja4h = "ge11cr14enus_998877665544_112233445566"
    http_df = pd.DataFrame({
        "id.orig_h": ["172.18.0.1", "172.18.0.1"],
        "id.resp_h": ["172.18.0.2", "172.18.0.2"],
        "id.resp_p": [3000, 3000],
        "ja4h": [real_browser_ja4h, "po11nn040000_a1b2c3d4e5f6_000000000000"],
        "user_agent": [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
        ],
        "uri": ["/rest/products/search?q=apple", "/rest/user/login"],
    })

    alerts = detect_ja4h_spoofing(http_df, "appsec/malicious_web", {real_browser_ja4h})
    assert len(alerts) == 1
    assert alerts[0]["detector"] == "ja4h_ua_spoofing"
    assert "missing_accept_language" in alerts[0]["evidence"]["anomalies"]


def test_detect_fingerprint_api_abuse_catches_stuffing_and_bola():
    login_rows = [
        {
            "ts": 100.0 + i * 0.1,
            "id.orig_h": "172.18.0.1",
            "id.resp_h": "172.18.0.2",
            "id.resp_p": 3000,
            "ja4h": "po11nn040000_111111111111_000000000000",
            "method": "POST",
            "uri": "/rest/user/login",
            "status_code": 401,
        }
        for i in range(12)
    ]
    bola_rows = [
        {
            "ts": 200.0 + i * 0.1,
            "id.orig_h": "172.18.0.1",
            "id.resp_h": "172.18.0.2",
            "id.resp_p": 3000,
            "ja4h": "ge11nn030000_222222222222_000000000000",
            "method": "GET",
            "uri": f"/api/BasketItems/{i}",
            "status_code": 401,
        }
        for i in range(1, 16)
    ]
    df = pd.DataFrame(login_rows + bola_rows)
    alerts = detect_fingerprint_api_abuse(df, "appsec/malicious_web")
    detectors = {a["detector"] for a in alerts}
    assert "ja4h_credential_stuffing" in detectors
    assert "bola_idor_enumeration" in detectors


def test_detect_web_payload_attacks_decodes_double_encoded_traversal_and_sqli(tmp_path):
    http_df = pd.DataFrame({
        "id.orig_h": ["172.18.0.1", "172.18.0.1"],
        "id.resp_h": ["172.18.0.2", "172.18.0.2"],
        "id.resp_p": [3000, 3000],
        "ja4h": ["ge11nn030000_333333333333_000000000000"] * 2,
        "method": ["GET", "GET"],
        "user_agent": ["sqlmap/1.8", "Nikto/2.5"],
        "uri": [
            "/rest/products/search?q=%27%20OR%201%3D1--",
            "/ftp/..%252f..%252f..%252fetc/passwd",
        ],
    })
    alerts = detect_web_payload_attacks(http_df, tmp_path / "missing_eve.json", "appsec/malicious_web")
    detectors = {a["detector"] for a in alerts}
    assert "sql_injection_probe" in detectors
    assert "path_traversal_or_sensitive_file" in detectors