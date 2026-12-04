"""
IPKOL SOC — Dmo Empreinte Numérique
Usage défensif et pédagogique uniquement.
Licence MIT
"""
import os
import json
import time
import socket
from datetime import datetime

import requests
import dns.resolver
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# ─── Cles API (via variables d'env sur Render) ───
BREACHDIR_API_KEY  = os.environ.get('BREACHDIR_API_KEY', '')
LEAKCHECK_API_KEY  = os.environ.get('LEAKCHECK_API_KEY', '')
VIRUSTOTAL_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY', '')
#RAPIDAPI_KEY = os.environ.get('RAPIDAPI_KEY', '')

# 1. Vérifier que la clé est chargée
#try:
#    from google.colab import userdata
#    RAPIDAPI_KEY = userdata.get('RAPIDAPI_KEY') or ''
#except Exception:
#    RAPIDAPI_KEY = os.environ.get('RAPIDAPI_KEY', '')

#print(f"Cle chargee : {'OUI len={len(RAPIDAPI_KEY)}' if RAPIDAPI_KEY else 'NON — c\'est le problème'}")

# ─── Helpers ───

def add_finding(findings, level, source, title, detail, action):
    findings.append({'level': level, 'source': source,
                     'title': title, 'detail': detail, 'action': action})


# ─── Check 1 : BreachDirectory ───
def check_breachdirectory(email):
    """
    XposedOrNot — gratuit, sans cle, 100 req/jour.
    2 appels : check-email + breach-analytics
    """
    try:
        # ─── Appel 1 : check-email (noms des fuites) ───
        r = requests.get(
            f'https://api.xposedornot.com/v1/check-email/{email}',
            timeout=15,
            headers={'User-Agent': 'IPKOL-SOC-Demo/1.0'}
        )
        if r.status_code == 429:
            return 'WARN', 'Quota XposedOrNot atteint (100 req/jour)'
        if r.status_code != 200:
            return 'WARN', f'XposedOrNot HTTP {r.status_code}'

        data = r.json()
        if data.get('status') != 'success':
            return 'INFO', 'Requete OK mais statut inattendu'

        all_breaches = []
        for group in data.get('breaches', []):
            if isinstance(group, list):
                all_breaches.extend(group)
            elif isinstance(group, str):
                all_breaches.append(group)

        if not all_breaches:
            return 'OK', 'Aucune fuite trouvee (XposedOrNot)'

        # ─── Appel 2 : breach-analytics (details) ───
        r2 = requests.get(
            'https://api.xposedornot.com/v1/breach-analytics',
            params={'email': email},
            timeout=15,
            headers={'User-Agent': 'IPKOL-SOC-Demo/1.0'}
        )

        plain_count = 0
        easy_count = 0
        risk_label = '?'
        risk_score = 0
        plain_breaches = []
        easy_breaches = []
        all_data_types = set()
        years = []

        if r2.status_code == 200:
            analytics = r2.json()
            metrics = analytics.get('BreachMetrics', {})

            # --- Passwords strength ---
            for ps in metrics.get('passwords_strength', []):
                plain_count = ps.get('PlainText', 0)
                easy_count = ps.get('EasyToCrack', 0)

            # --- Risk ---
            for rk in metrics.get('risk', []):
                risk_label = rk.get('risk_label', '?')
                risk_score = rk.get('risk_score', 0)

            # --- Breaches details ---
            exposed = analytics.get('ExposedBreaches', {})
            for b in exposed.get('breaches_details', []):
                pr = b.get('password_risk', 'unknown').lower()
                name = b.get('breach', '?')
                year = b.get('xposed_date', '?')
                xdata = b.get('xposed_data', '')

                if pr == 'plaintext':
                    plain_breaches.append(name)
                elif pr == 'easytocrack':
                    easy_breaches.append(name)

                if year and year.isdigit():
                    years.append(int(year))

                # Extraire types de données
                for dt in xdata.split(';'):
                    dt = dt.strip()
                    if dt:
                        all_data_types.add(dt)

            # --- Yearwise (fuites recentes) ---
            yearwise = metrics.get('yearwise_details', [{}])[0]
            recent_count = 0
            for k, v in yearwise.items():
                if k.startswith('y20') and int(k[1:]) >= 2022:
                    recent_count += v

        # ─── Construire le finding ───
        if plain_count > 0:
            level = 'CRITIQUE'
            detail = (
                f'{len(all_breaches)} fuite(s) — {plain_count} MOT DE PASSE EN CLAIR '
                f'({", ".join(plain_breaches)}). '
                f'Risk : {risk_label} ({risk_score}/100). '
                f'Fuites recentes (2022+) : {recent_count}. '
                f'Donnees exposees : {", ".join(sorted(all_data_types)[:6])}'
            )
        elif easy_count > 0:
            level = 'CRITIQUE'
            detail = (
                f'{len(all_breaches)} fuite(s) — {easy_count} mdp FACILE A CRACKER '
                f'(MD5/SHA1) ({", ".join(easy_breaches)}). '
                f'Risk : {risk_label} ({risk_score}/100). '
                f'Donnees : {", ".join(sorted(all_data_types)[:6])}'
            )
        else:
            level = 'ELEVE' if len(all_breaches) >= 3 else 'INFO'
            detail = (
                f'{len(all_breaches)} fuite(s) : {", ".join(all_breaches[:6])}. '
                f'Risk : {risk_label} ({risk_score}/100). '
                f'Fuites recentes (2022+) : {recent_count}. '
                f'Donnees : {", ".join(sorted(all_data_types)[:6])}'
            )

        return level, detail

    except Exception as e:
        return 'ERROR', f'XposedOrNot : {e}'     

# ─── Check 2 : LeakCheck ───
def check_leakcheck(email):
    if not LEAKCHECK_API_KEY:
        return None, 'Cle LeakCheck non configuree'
    try:
        r = requests.get(
            'https://leakcheck.io/api/public',
            params={'key': LEAKCHECK_API_KEY, 'check': email},
            timeout=10
        )
        if r.status_code == 200:
            data = r.json()
            if data.get('success') and data.get('found', 0) > 0:
                nb = data['found']
                sources = [s.get('name', '?') for s in data.get('sources', [])]
                recent = [s for s in data.get('sources', []) if int(str(s.get('date', '2000'))[:4]) >= 2022]
                level = 'CRITIQUE' if (nb >= 3 or recent) else 'ELEVE'
                return level, f'Email dans {nb} fuite(s) : {", ".join(sources[:5])}'
            elif data.get('success'):
                return 'OK', 'Email non trouve dans les fuites'
            return 'WARN', data.get('error', 'Reponse inattendue')
        elif r.status_code == 429:
            return 'WARN', 'Quota atteint (10 req/jour)'
        return 'WARN', f'Reponse {r.status_code}'
    except Exception as e:
        return 'ERROR', str(e)


# ─── Check 3 : DNS SPF / DMARC ───
def check_dns(domain):
    findings = []
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    # SPF
    try:
        answers = resolver.resolve(domain, 'TXT')
        spf_list = [str(a) for a in answers if 'v=spf1' in str(a)]
        if spf_list:
            spf = spf_list[0]
            if '~all' in spf or '?all' in spf:
                findings.append({'level': 'ELEVE', 'source': 'DNS',
                    'title': 'SPF permissif (~all ou ?all)',
                    'detail': spf[:120],
                    'action': 'Passer a -all (hardfail).'})
            elif '-all' in spf:
                findings.append({'level': 'OK', 'source': 'DNS',
                    'title': 'SPF strict (-all)',
                    'detail': spf[:120], 'action': ''})
            else:
                findings.append({'level': 'INFO', 'source': 'DNS',
                    'title': 'SPF present mais inhabituel',
                    'detail': spf[:120], 'action': 'Verifier la politique.'})
        else:
            findings.append({'level': 'CRITIQUE', 'source': 'DNS',
                'title': 'Aucun enregistrement SPF',
                'detail': f'{domain} peut etre usurpe par email.',
                'action': 'Ajouter : v=spf1 include:... -all'})
    except Exception:
        findings.append({'level': 'CRITIQUE', 'source': 'DNS',
            'title': 'SPF : erreur de resolution',
            'detail': 'Impossible de resoudre le TXT du domaine.',
            'action': 'Verifier le domaine.'})

    # DMARC
    try:
        dmarc_ans = resolver.resolve(f'_dmarc.{domain}', 'TXT')
        dmarc = str(list(dmarc_ans)[0])
        if 'p=none' in dmarc:
            findings.append({'level': 'ELEVE', 'source': 'DNS',
                'title': 'DMARC en mode monitoring (p=none)',
                'detail': dmarc[:120],
                'action': 'Passer a p=quarantine ou p=reject.'})
        elif 'p=quarantine' in dmarc or 'p=reject' in dmarc:
            findings.append({'level': 'OK', 'source': 'DNS',
                'title': 'DMARC protecteur',
                'detail': dmarc[:120], 'action': ''})
    except dns.resolver.NXDOMAIN:
        findings.append({'level': 'CRITIQUE', 'source': 'DNS',
            'title': 'Aucun enregistrement DMARC',
            'detail': f'{domain} peut etre usurpe pour du phishing.',
            'action': 'Ajouter : v=DMARC1; p=quarantine; rua=mailto:dmarc@domaine.fr'})
    except Exception:
        findings.append({'level': 'INFO', 'source': 'DNS',
            'title': 'DMARC : erreur de resolution',
            'detail': 'Inconclusive.', 'action': ''})

    return findings


# ─── Check 4 : crt.sh ───
def check_crtsh(domain):
    findings = []
    try:
        r = requests.get(
            f'https://crt.sh/?q=%.{domain}&output=json',
            timeout=15,
            headers={'User-Agent': 'IPKOL-SOC-Demo/1.0'}
        )
        if r.status_code == 200 and r.text.strip().startswith('['):
            certs = r.json()
            subs = set()
            for c in certs:
                for n in c.get('name_value', '').split('\n'):
                    n = n.strip().lstrip('*.')
                    if n and n != domain and '.' in n:
                        subs.add(n)
            subs = sorted(subs)[:30]
            if subs:
                sensitive = [s for s in subs if any(k in s for k in
                    ['admin', 'vpn', 'remote', 'webmail', 'ftp', 'dev', 'staging', 'test', 'backup', 'api'])]
                findings.append({'level': 'INFO', 'source': 'crt.sh',
                    'title': f'{len(subs)} sous-domaine(s) indexes publiquement',
                    'detail': ', '.join(subs[:10]) + (' ...' if len(subs) > 10 else ''),
                    'action': 'Verifier que chaque sous-domaine est actif et necessaire.'})
                if sensitive:
                    findings.append({'level': 'ELEVE', 'source': 'crt.sh',
                        'title': f'{len(sensitive)} sous-domaine(s) sensibles',
                        'detail': ', '.join(sensitive),
                        'action': 'Restreindre l acces si inutilises.'})
            else:
                findings.append({'level': 'OK', 'source': 'crt.sh',
                    'title': 'Aucun sous-domaine supplementaire',
                    'detail': '', 'action': ''})
        else:
            findings.append({'level': 'WARN', 'source': 'crt.sh',
                'title': f'Reponse {r.status_code}', 'detail': '', 'action': ''})
    except Exception as e:
        findings.append({'level': 'ERROR', 'source': 'crt.sh',
            'title': 'Erreur', 'detail': str(e), 'action': ''})
    return findings


# ─── Check 5 : dnstwist (timeout 45s) ───
def check_dnstwist(domain):
    findings = []
    try:
        import dnstwist
        fuzzed = dnstwist.run(domain=domain, registered=True, threads=20, format='list')
        typos = [d for d in fuzzed if d.get('domain') and d['domain'] != domain]
        if typos:
            with_mx  = [d for d in typos if d.get('mx')]
            with_ip  = [d for d in typos if d.get('dns-a') and not d.get('mx')]
            if with_mx:
                mx_list = ', '.join([d['domain'] for d in with_mx[:5]])
                findings.append({'level': 'CRITIQUE', 'source': 'dnstwist',
                    'title': f'{len(with_mx)} domaine(s) similaire(s) avec MX (phishing)',
                    'detail': mx_list,
                    'action': 'Surveiller. Depot de marque. Alerter partenaires.'})
            if with_ip:
                ip_list = ', '.join([d['domain'] for d in with_ip[:5]])
                findings.append({'level': 'ELEVE', 'source': 'dnstwist',
                    'title': f'{len(with_ip)} domaine(s) similaire(s) enregistres',
                    'detail': ip_list,
                    'action': 'Verifier le contenu. Signaler si usurpation.'})
            if not with_mx and not with_ip:
                findings.append({'level': 'INFO', 'source': 'dnstwist',
                    'title': f'{len(typos)} variantes enregistrees (sans service actif)',
                    'detail': ', '.join([d['domain'] for d in typos[:5]]),
                    'action': 'Surveiller.'})
        else:
            findings.append({'level': 'OK', 'source': 'dnstwist',
                'title': 'Aucun domaine similaire enregistre',
                'detail': '', 'action': ''})
    except ImportError:
        findings.append({'level': 'WARN', 'source': 'dnstwist',
            'title': 'Module non installe', 'detail': 'pip install dnstwist', 'action': ''})
    except Exception as e:
        findings.append({'level': 'ERROR', 'source': 'dnstwist',
            'title': 'Erreur', 'detail': str(e), 'action': ''})
    return findings


# ─── Check 6 : VirusTotal ───
def check_virustotal(domain):
    if not VIRUSTOTAL_API_KEY:
        return None, 'Cle VirusTotal non configuree'
    try:
        r = requests.get(
            f'https://www.virustotal.com/api/v3/domains/{domain}',
            headers={'x-apikey': VIRUSTOTAL_API_KEY},
            timeout=15
        )
        if r.status_code == 200:
            attrs = r.json().get('data', {}).get('attributes', {})
            stats = attrs.get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            reputation = attrs.get('reputation', 0)
            if malicious > 0:
                return 'CRITIQUE', f'Domaine malveillant ({malicious} moteurs, rep {reputation})'
            elif suspicious > 0:
                return 'ELEVE', f'Domaine suspect ({suspicious} moteurs, rep {reputation})'
            return 'OK', f'Domaine propre (reputation {reputation})'
        elif r.status_code == 404:
            return 'INFO', 'Domaine inconnu de VirusTotal'
        return 'WARN', f'Reponse {r.status_code}'
    except Exception as e:
        return 'ERROR', str(e)


# ─── Check 7 : HudsonRock ───
def check_hudsonrock(domain):
    try:
        r = requests.get(
            f'https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={domain}',
            timeout=15,
            headers={'User-Agent': 'IPKOL-SOC-Demo/1.0'}
        )
        if r.status_code == 200:
            data = r.json()
            employees = data.get('employees', [])
            clients = data.get('clients', [])
            findings = []
            if employees:
                findings.append({'level': 'CRITIQUE', 'source': 'HudsonRock',
                    'title': f'{len(employees)} PC employe(s) infecte(s) par infostealer',
                    'detail': 'Credentials internes exfiltres.',
                    'action': 'Identifier les postes. Reinitialiser TOUS les acces.'})
            if clients:
                findings.append({'level': 'ELEVE', 'source': 'HudsonRock',
                    'title': f'{len(clients)} PC client(s) infectes lies au domaine',
                    'detail': 'Clients avaient vos credentials sur machines infectees.',
                    'action': 'Notifier les clients. Forcer reinitialisation.'})
            if not findings:
                findings.append({'level': 'OK', 'source': 'HudsonRock',
                    'title': 'Aucun PC infecte trouve', 'detail': '', 'action': ''})
            return findings
        elif r.status_code == 429:
            return [{'level': 'WARN', 'source': 'HudsonRock',
                     'title': 'Rate limit', 'detail': 'Reessayer plus tard.', 'action': ''}]
        return [{'level': 'WARN', 'source': 'HudsonRock',
                 'title': f'Reponse {r.status_code}', 'detail': '', 'action': ''}]
    except Exception as e:
        return [{'level': 'ERROR', 'source': 'HudsonRock',
                 'title': 'Erreur', 'detail': str(e), 'action': ''}]


# ─── Check 8 : Shodan InternetDB (GRATUIT, sans cle) ───
def check_shodan(domain):
    """Resout le domaine en IP puis interroge InternetDB (sans cle API)."""
    findings = []
    try:
        # Resoudre l'IP du domaine
        try:
            ip = socket.gethostbyname(domain)
        except socket.gaierror:
            findings.append({'level': 'INFO', 'source': 'Shodan',
                'title': 'Domaine non resolvable en IP',
                'detail': '', 'action': ''})
            return findings

        r = requests.get(f'https://internetdb.shodan.io/{ip}', timeout=10)
        if r.status_code == 200:
            data = r.json()
            ports = data.get('ports', [])
            vulns = data.get('vulns', [])
            hostnames = data.get('hostnames', [])
            tags = data.get('tags', [])
            cpes = data.get('cpe', [])

            # Ports critiques
            critical_ports = [p for p in ports if p in (21, 23, 3389, 445, 1433, 3306, 5432, 27017, 6379)]
            open_ports_str = ', '.join(map(str, sorted(ports)[:20]))

            if critical_ports:
                findings.append({'level': 'CRITIQUE', 'source': 'Shodan',
                    'title': f'Ports critiques ouverts : {", ".join(map(str, critical_ports))}',
                    'detail': f'IP {ip} — Ports ouverts : {open_ports_str}',
                    'action': 'Fermer immediatement ces ports ou les restreindre via ACL.'})
            elif ports:
                findings.append({'level': 'ELEVE', 'source': 'Shodan',
                    'title': f'{len(ports)} port(s) ouverts sur {ip}',
                    'detail': f'Ports : {open_ports_str}',
                    'action': 'Auditer chaque port ouvert. Fermer les inutiles.'})
            else:
                findings.append({'level': 'OK', 'source': 'Shodan',
                    'title': 'Aucun port ouvert detecte',
                    'detail': f'IP {ip}', 'action': ''})

            # CVEs
            if vulns:
                cve_list = ', '.join(vulns[:10])
                findings.append({'level': 'ELEVE', 'source': 'Shodan',
                    'title': f'{len(vulns)} vulnerabilite(s) connue(s) (CVE)',
                    'detail': cve_list,
                    'action': 'Patcher les services exposes.'})

            # Tags interessants
            risky_tags = [t for t in tags if t.lower() in
                          ('vpn', 'remote', 'admin', 'ftp', 'smtp', 'telnet', 'vnc', 'ics')]
            if risky_tags:
                findings.append({'level': 'ELEVE', 'source': 'Shodan',
                    'title': f'Services exposes : {", ".join(risky_tags)}',
                    'detail': f'IP {ip} — Hostnames : {", ".join(hostnames[:5])}',
                    'action': 'Restreindre l acces a ces services.'})

        elif r.status_code == 404:
            findings.append({'level': 'INFO', 'source': 'Shodan',
                'title': f'IP {ip} non indexee par Shodan',
                'detail': '', 'action': ''})
        else:
            findings.append({'level': 'WARN', 'source': 'Shodan',
                'title': f'Reponse {r.status_code}', 'detail': '', 'action': ''})
    except Exception as e:
        findings.append({'level': 'ERROR', 'source': 'Shodan',
            'title': 'Erreur', 'detail': str(e), 'action': ''})
    return findings


# ─── Orchestrateur ───
def run_scan(email, domain):
    findings = []
    results_meta = []

    # 1. BreachDirectory
    level, detail = check_breachdirectory(email)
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

    result = run_scan(email, domain)
    return jsonify(result)


# ─── Dev ───
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)   