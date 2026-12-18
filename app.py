import random
from flask import Flask, jsonify, render_template, request
from src.database import (
    init_db,
    get_all_incidents,
    get_incident_detail,
    update_incident_status,
    get_blocked_ips,
)
from src.playbook_engine import run_playbook

app = Flask(__name__)
init_db()

SAMPLE_SCENARIOS = [
    {"ioc": "185.220.101.4", "type": "ip", "source": "SIEM Brute-Force Alert"},
    {"ioc": "45.155.205.233", "type": "ip", "source": "NetHunter C2 Beacon"},
    {"ioc": "103.251.167.20", "type": "ip", "source": "Firewall SYN Flood"},
    {"ioc": "evil-c2-node.xyz", "type": "domain", "source": "DNS Tunneling Alert"},
    {"ioc": "eicar-hash-test", "type": "hash", "source": "EDR File Quarantine"},
    {"ioc": "8.8.8.8", "type": "ip", "source": "Routine SOC Triage"},
]


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/trigger", methods=["POST"])
def trigger_playbook():
    data = request.get_json(silent=True) or {}
    ioc_value = (data.get("ioc_value") or "").strip()
    ioc_type = (data.get("ioc_type") or "ip").strip().lower()
    source_alert = (data.get("source_alert") or "Manual SOC Trigger").strip()

    if not ioc_value:
        return jsonify({"error": "Lütfen bir IP, domain veya hash değeri girin."}), 400
    if ioc_type not in ("ip", "domain", "hash"):
        ioc_type = "ip"

    result = run_playbook(ioc_value, ioc_type, source_alert)
    return jsonify(result), 201


@app.route("/api/simulate", methods=["POST"])
def simulate_attack():
    scenario = random.choice(SAMPLE_SCENARIOS)
    result = run_playbook(scenario["ioc"], scenario["type"], scenario["source"])
    return jsonify(result), 201


@app.route("/api/incidents", methods=["GET"])
def list_incidents():
    return jsonify(get_all_incidents())


@app.route("/api/incidents/<int:incident_id>", methods=["GET"])
def incident_detail(incident_id: int):
    detail = get_incident_detail(incident_id)
    if not detail:
        return jsonify({"error": "Vaka bulunamadı."}), 404
    return jsonify(detail)


@app.route("/api/incidents/<int:incident_id>/status", methods=["POST"])
def change_status(incident_id: int):
    data = request.get_json(silent=True) or {}
    new_status = (data.get("status") or "").upper()
    if new_status not in ("OPEN", "CONTAINED", "CLOSED"):
        return jsonify({"error": "Geçersiz durum."}), 400
    ok = update_incident_status(incident_id, new_status)
    if not ok:
        return jsonify({"error": "Vaka bulunamadı."}), 404
    return jsonify({"ok": True, "status": new_status})


@app.route("/api/blocked", methods=["GET"])
def list_blocked():
    return jsonify(get_blocked_ips())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
