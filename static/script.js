async function triggerManual() {
    const ioc = document.getElementById("iocInput").value.trim();
    const type = document.getElementById("iocType").value;
    if (!ioc) {
        alert("Lütfen bir IP, domain veya hash değeri girin.");
        return;
    }
    const res = await fetch("/api/trigger", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ioc_value: ioc, ioc_type: type, source_alert: "Manual SOC Trigger" })
    });
    const data = await res.json();
    if (data.error) { alert(data.error); return; }
    document.getElementById("iocInput").value = "";
    await refreshAll();
    loadTimeline(data.incident_id);
}

async function simulateAttack() {
    const res = await fetch("/api/simulate", { method: "POST" });
    const data = await res.json();
    await refreshAll();
    loadTimeline(data.incident_id);
}

async function refreshAll() {
    const [incRes, blkRes] = await Promise.all([
        fetch("/api/incidents"),
        fetch("/api/blocked")
    ]);
    const incidents = await incRes.json();
    const blocked = await blkRes.json();

    document.getElementById("statTotal").textContent = incidents.length;
    document.getElementById("statContained").textContent = incidents.filter(i => i.status === "CONTAINED").length;
    document.getElementById("statClosed").textContent = incidents.filter(i => i.status === "CLOSED").length;
    document.getElementById("statBlocked").textContent = blocked.length;

    const incBody = document.getElementById("incidentsBody");
    if (!incidents.length) {
        incBody.innerHTML = '<tr><td colspan="5" class="muted center">Henüz vaka yok.</td></tr>';
    } else {
        incBody.innerHTML = incidents.map(i => `
            <tr onclick="loadTimeline(${i.id})">
                <td>#${i.id}</td>
                <td>${i.title}</td>
                <td><strong>${i.risk_score}</strong>/100</td>
                <td><span class="pill pill-${i.status}">${i.status}</span></td>
                <td>
                    ${i.status !== "CLOSED"
                        ? `<button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); closeIncident(${i.id})">Kapat</button>`
                        : '<span class="muted">Tamam</span>'}
                </td>
            </tr>
        `).join("");
    }

    const blkBody = document.getElementById("blockedBody");
    if (!blocked.length) {
        blkBody.innerHTML = '<tr><td colspan="4" class="muted center">Henüz engellenen gösterge yok.</td></tr>';
    } else {
        blkBody.innerHTML = blocked.map(b => `
            <tr>
                <td>${b.blocked_at}</td>
                <td><strong>${b.ioc_value}</strong></td>
                <td>${b.reason}</td>
                <td><code>${b.firewall_rule}</code></td>
            </tr>
        `).join("");
    }
}

async function loadTimeline(id) {
    const res = await fetch("/api/incidents/" + id);
    const data = await res.json();
    const box = document.getElementById("timelineBox");
    if (!data.timeline || !data.timeline.length) {
        box.innerHTML = '<div class="muted">Bu vaka için kayıtlı adım yok.</div>';
        return;
    }
    box.innerHTML =
        `<div class="muted" style="margin-bottom:6px;"><strong>Vaka #${data.id}:</strong> ${data.playbook_name}</div>` +
        data.timeline.map(ev => `
            <div class="tl-item tl-${ev.status}">
                <div><span class="tl-stage">[${ev.stage}]</span> <span class="muted">${ev.timestamp}</span></div>
                <div style="margin-top:3px;">${ev.action}</div>
            </div>
        `).join("");
}

async function closeIncident(id) {
    await fetch("/api/incidents/" + id + "/status", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "CLOSED" })
    });
    await refreshAll();
    loadTimeline(id);
}

refreshAll();