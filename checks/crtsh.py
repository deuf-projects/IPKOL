# ─── Check 4 : crt.sh ───
import requests
import dns.resolver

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
