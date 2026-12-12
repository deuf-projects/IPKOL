# ─── Check 8 : Shodan InternetDB (GRATUIT, sans cle) ───
import socket
import requests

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

