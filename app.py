"""
IPKOL SOC — Démo Empreinte Numérique
Usage défensif et pédagogique uniquement.
Licence MIT
"""

# ── Checks - Librairies  ──
from checks.osintverse import check_osintverse
from checks.xposedornot import check_xon
from checks.breachdirectory import check_bd, dehash_bd
from checks.virustotal import check_virustotal
from checks.crtsh import check_crtsh
from checks.dnstwist import check_dnstwist
from checks.dns import check_dns
from checks.leakcheck import check_leakcheck
from checks.hudsonrock import check_hudsonrock
from checks.shodan import check_shodan

import os
import json
import time
import socket
from datetime import datetime

import requests
import dns.resolver
import dnstwist
from flask import Flask, jsonify, render_template, request
#from google.colab import userdata
import os

# ── Secrets (résolus par config.py selon l'environnement) ──
from config import VIRUSTOTAL_API_KEY, RAPIDAPI_KEY, BREACHDIR_API_KEY, LEAKCHECK_API_KEY

app = Flask(__name__)

# ─── Orchestrateur ───
def run_scan(email, domain):
    findings = []
    results_meta = []

    # 1. Xposedornot - XON
    level, detail = check_xon(email)
    if level:
        findings.append({'level': level, 'source': 'BreachDirectory',
                         'title': detail, 'detail': '', 'action': ''})
        results_meta.append({'source': 'BreachDirectory', 'status': level})

    # 2. LeakCheck
    level, detail = check_leakcheck(email)
    if level:
        findings.append({'level': level, 'source': 'LeakCheck',
                         'title': detail, 'detail': '', 'action': ''})
        results_meta.append({'source': 'LeakCheck', 'status': level})

    # 3. DNS
    dns_findings = check_dns(domain)
    findings.extend(dns_findings)
    results_meta.append({'source': 'DNS', 'status': 'done',
                         'count': len(dns_findings)})

    # 4. crt.sh
    crt_findings = check_crtsh(domain)
    findings.extend(crt_findings)
    results_meta.append({'source': 'crt.sh', 'status': 'done',
                         'count': len(crt_findings)})

    # 5. dnstwist
    dt_findings = check_dnstwist(domain)
    findings.extend(dt_findings)
    results_meta.append({'source': 'dnstwist', 'status': 'done',
                         'count': len(dt_findings)})

    # 6. VirusTotal
    level, detail = check_virustotal(domain)
    if level:
        findings.append({'level': level, 'source': 'VirusTotal',
                         'title': detail, 'detail': '', 'action': ''})
        results_meta.append({'source': 'VirusTotal', 'status': level})

    # 7. HudsonRock
    hr_findings = check_hudsonrock(domain)
    findings.extend(hr_findings)
    results_meta.append({'source': 'HudsonRock', 'status': 'done',
                         'count': len(hr_findings)})

    # 8. Shodan InternetDB
    shodan_findings = check_shodan(domain)
    findings.extend(shodan_findings)
    results_meta.append({'source': 'Shodan', 'status': 'done',
                         'count': len(shodan_findings)})

        # 9. OSINTverse / DeHashed
    ov_findings = check_osintverse(email)
    findings.extend(ov_findings)
    results_meta.append({'source': 'OSINTverse/DeHashed', 'status': 'done',
                         'count': len(ov_findings)})

    # Score
    critiques = [f for f in findings if f['level'] == 'CRITIQUE']
    eleves    = [f for f in findings if f['level'] == 'ELEVE']
    infos     = [f for f in findings if f['level'] == 'INFO']
    score = min(100, len(critiques) * 25 + len(eleves) * 10 + len(infos) * 3)

    verdict = 'CRITIQUE' if score >= 50 else 'ELEVE' if score >= 20 else 'FAIBLE'

    return {
        'email': email,
        'domain': domain,
        'date': datetime.now().strftime('%d/%m/%Y %H:%M'),
        'score': score,
        'verdict': verdict,
        'counts': {'CRITIQUE': len(critiques), 'ELEVE': len(eleves), 'INFO': len(infos)},
        'findings': findings,
        'sources': results_meta
    }


# ─── Routes ───
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def api_scan():
    data = request.get_json(force=True)
    email = data.get('email', '').strip()
    if not email:
        return jsonify({'error': 'email requis'}), 400

    domain = email.split('@')[-1] if '@' in email else email
    if not domain or '.' not in domain:
        return jsonify({'error': 'domaine invalide'}), 400

    # On lance d'abord le scan global
    result = run_scan(email, domain)

    # Mode démo : enrichissement du dictionnaire "result" avec le dehash BreachDirectory
    if data.get("demo_dehash"):
        entries = check_bd(email, RAPIDAPI_KEY)
        for e in entries:
            if e.get("sha1"):
                pw = dehash_bd(e["sha1"], RAPIDAPI_KEY)
                if pw:
                    result["dehash"] = pw
                    break

    return jsonify(result)

@app.route("/health")
def health():
    return {"status": "ok"}

@app.route("/api/scan/email", methods=["POST"])
def scan_email():
    email = request.json.get("email", "")
    if not email:
        return jsonify({"error": "email requis"}), 400
    level, detail = check_xon(email)
    return jsonify({"level": level, "detail": detail})

# ─── Dev ───
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
