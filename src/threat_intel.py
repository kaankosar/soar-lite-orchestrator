from typing import Dict, Any

KNOWN_INDICATORS = {
    "185.220.101.4": {"score": 96, "category": "Tor Exit Node / Brute Force", "source": "AbuseIPDB + Internal CTI", "country": "DE"},
    "45.155.205.233": {"score": 92, "category": "C2 Server / Botnet", "source": "AlienVault OTX", "country": "RU"},
    "103.251.167.20": {"score": 88, "category": "Port Scanner / Recon", "source": "Shodan + MISP", "country": "SG"},
    "194.26.135.88": {"score": 74, "category": "Suspicious Phishing Host", "source": "URLHaus", "country": "NL"},
    "eicar-hash-test": {"score": 99, "category": "Malware Signature (Test)", "source": "VirusTotal Sim", "country": "N/A"},
    "evil-c2-node.xyz": {"score": 95, "category": "DNS Tunneling C2 Domain", "source": "ThreatFox Sim", "country": "N/A"},
}


def lookup_ioc(ioc_value: str, ioc_type: str = "ip") -> Dict[str, Any]:
    """Verilen IOC (IP, domain veya hash) için itibar skoru ve kategori döndürür."""
    val = ioc_value.strip().lower()
    if val in KNOWN_INDICATORS:
        info = KNOWN_INDICATORS[val]
        score = info["score"]
        return {
            "ioc": ioc_value.strip(),
            "type": ioc_type,
            "score": score,
            "risk_level": "CRITICAL" if score >= 90 else ("HIGH" if score >= 70 else "MEDIUM"),
            "category": info["category"],
            "source": info["source"],
            "country": info["country"],
            "malicious": score >= 70,
        }

    # Bilinmeyen IOC'ler için temel heuristik (güvenli / düşük risk)
    return {
        "ioc": ioc_value.strip(),
        "type": ioc_type,
        "score": 12,
        "risk_level": "LOW",
        "category": "Benign / No Active Hits",
        "source": "Internal CTI Cache",
        "country": "Unknown",
        "malicious": False,
    }
