from typing import Dict, Any
from src.threat_intel import lookup_ioc
from src.database import create_incident, add_timeline_event, block_indicator


def _build_firewall_rule(ioc_value: str, ioc_type: str) -> str:
    if ioc_type == "ip":
        return f"iptables -A INPUT -s {ioc_value} -j DROP && iptables -A OUTPUT -d {ioc_value} -j DROP"
    if ioc_type == "domain":
        return f"unbound-control local_data {ioc_value}. A 0.0.0.0  # DNS Sinkhole"
    return f"edr-agent --quarantine-hash {ioc_value} --action block"


def run_playbook(ioc_value: str, ioc_type: str = "ip", source_alert: str = "Manual SOC Trigger") -> Dict[str, Any]:
    """Verilen IOC için tam otomatik 5 aşamalı SOAR Playbook iş akışını çalıştırır."""
    intel = lookup_ioc(ioc_value, ioc_type)
    score = intel["score"]
    severity = intel["risk_level"]
    is_malicious = intel["malicious"]

    if is_malicious:
        playbook_name = "PB-01: Auto-Contain & Firewall Block"
        status = "CONTAINED"
        fw_rule = _build_firewall_rule(intel["ioc"], ioc_type)
        title = f"[{severity}] {intel['category']} — {intel['ioc']}"
    else:
        playbook_name = "PB-02: Triage & Auto-Close (Benign)"
        status = "CLOSED"
        fw_rule = ""
        title = f"[LOW] Temiz/Düşük Riskli Gösterge — {intel['ioc']}"

    inc_id = create_incident(
        title=title,
        ioc_value=intel["ioc"],
        ioc_type=ioc_type,
        risk_score=score,
        severity=severity,
        status=status,
        playbook_name=playbook_name,
        firewall_rule=fw_rule,
    )

    # 1. INGEST
    add_timeline_event(inc_id, "INGEST", f"Alarm alındı ({source_alert}). Gösterge: {intel['ioc']} ({ioc_type.upper()}).", "OK")

    # 2. ENRICH
    add_timeline_event(
        inc_id,
        "ENRICH",
        f"Threat Intel sorgulandı ({intel['source']}). Skor: {score}/100 | Kategori: {intel['category']} | Ülke: {intel['country']}.",
        "OK",
    )

    # 3. DECIDE & 4. CONTAIN
    if is_malicious:
        add_timeline_event(inc_id, "DECIDE", f"Risk skoru ({score}) eşik değerinin (70) üzerinde. Otomatik izolasyon başlatıldı.", "WARN")
        block_indicator(intel["ioc"], intel["category"], fw_rule)
        add_timeline_event(inc_id, "CONTAIN", f"Otomatik engelleme kuralı uygulandı: {fw_rule}", "BLOCKED")
        add_timeline_event(inc_id, "NOTIFY", "SOC L1/L2 kanalına yüksek öncelikli vaka özeti iletildi. Vaka durumu: CONTAINED.", "OK")
    else:
        add_timeline_event(inc_id, "DECIDE", f"Risk skoru ({score}) güvenli sınırda. Zararlı eşleşme bulunamadı.", "OK")
        add_timeline_event(inc_id, "NOTIFY", "Yanlış pozitif / düşük risk olarak işaretlendi ve otomatik kapatıldı (CLOSED).", "OK")

    return {
        "incident_id": inc_id,
        "intel": intel,
        "playbook": playbook_name,
        "status": status,
        "firewall_rule": fw_rule,
    }
