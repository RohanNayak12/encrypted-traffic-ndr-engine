import duckdb

con = duckdb.connect()

print("=== 1. High-Priority Correlated Threats (Multi-Engine Convergence) ===")
q_corr = """
SELECT
    pcap,
    src,
    COALESCE(domain, dest || ':' || CAST(dest_port AS VARCHAR)) AS target,
    COUNT(DISTINCT detector) AS engines_triggered,
    STRING_AGG(DISTINCT detector, ' + ') AS detectors,
    STRING_AGG(DISTINCT mitre_technique, ', ') AS mitre_ids,
    COUNT(*) AS total_alerts
FROM read_json_auto('output/ndr_alerts.jsonl', union_by_name=true)
GROUP BY pcap, src, target
HAVING COUNT(DISTINCT detector) >= 2 OR MAX(CASE WHEN detector = 'dns_tunneling' THEN 1 ELSE 0 END) = 1
ORDER BY engines_triggered DESC, total_alerts DESC;
"""
print(con.sql(q_corr).df().to_string(index=False))

print("\n=== 2. Top Anomalous JA4 Fingerprints Across Malicious Captures ===")
q_ja4 = """
SELECT
    pcap,
    ja4[1] AS ja4_fingerprint,
    COUNT(DISTINCT dest) AS unique_c2_ips,
    SUM(CAST(evidence.tls_sessions AS INTEGER)) AS total_tls_sessions
FROM read_json_auto('output/ndr_alerts.jsonl', union_by_name=true)
WHERE detector = 'tls_ja4_anomaly' AND NOT starts_with(pcap, 'benign/')
GROUP BY pcap, ja4_fingerprint
ORDER BY total_tls_sessions DESC;
"""
print(con.sql(q_ja4).df().to_string(index=False))

print("\n=== 3. MITRE ATT&CK Coverage Breakdown ===")
q_mitre = """
SELECT
    mitre_technique,
    detector,
    COUNT(*) AS alert_count,
    COUNT(DISTINCT pcap) AS pcaps_matched
FROM read_json_auto('output/ndr_alerts.jsonl', union_by_name=true)
WHERE NOT starts_with(pcap, 'benign/')
GROUP BY mitre_technique, detector
ORDER BY mitre_technique, detector;
"""
print(con.sql(q_mitre).df().to_string(index=False))