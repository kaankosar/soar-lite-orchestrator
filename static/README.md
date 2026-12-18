# ⚡ SOAR-Lite — Automated Incident Response & Playbook Orchestrator

**SOAR-Lite**, şüpheli göstergeleri (IP, Domain, Hash) otomatik olarak zenginleştiren, risk skoruna göre karar veren, **Firewall / EDR engelleme kuralı** üreten ve tüm müdahale adımlarını zaman çizelgesinde (Timeline) kaydeden **Docker** destekli bir Blue Team / SOAR platformudur.

## ✨ Özellikler
- **5 Aşamalı Otomatik Playbook Motoru (`src/playbook_engine.py`):** `INGEST` → `ENRICH` → `DECIDE` → `CONTAIN` → `NOTIFY` iş akışı.
- **Tehdit İstihbaratı Simülatörü (`src/threat_intel.py`):** IP, domain ve dosya hash'leri için itibar skoru (0-100) ve kategori analizi.
- **Otomatik İzolasyon (Auto-Containment):** Risk skoru ≥ 70 olan göstergeler için otomatik `iptables`, DNS Sinkhole veya EDR karantina kuralı üretir.
- **Vaka Yönetimi & Timeline (`src/database.py`):** SQLite tabanlı vaka takibi (`OPEN`, `CONTAINED`, `CLOSED`) ve zaman çizelgesi kaydı.
- **Docker & Production Hazır:** `Dockerfile` (Python 3.11 + Gunicorn) ve `docker-compose.yml` ile tek komutta kurulum.

## 🛠️ Teknoloji Yığını
- **Backend:** Python 3.11, Flask, Gunicorn, SQLite3
- **Frontend:** HTML5, CSS3 (Dark SOC Theme), Vanilla JavaScript
- **DevOps / Dağıtım:** Docker, Docker Compose

## 🚀 Docker ile Çalıştırma (Önerilen)
```bash
git clone [https://github.com/kaankosar/soar-lite-orchestrator.git](https://github.com/kaankosar/soar-lite-orchestrator.git)
cd soar-lite-orchestrator
docker compose up --build