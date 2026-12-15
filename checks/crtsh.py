
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

def _build_session():
    session = requests.Session()
    retry = Retry(
        total=4,
        backoff_factor=1.0,          # 1s, 2s, 4s, 8s entre tentatives
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],     # GET est idempotent → retry sûr
        respect_retry_after_header=True,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    return session

def check_crtsh(domain):
    findings = []
    try:
        r = _build_session().get(
            f'https://crt.sh/?q=%.{domain}&output=json',
            timeout=(5, 30),  # (connect, read)
            headers={'User-Agent': 'IPKOL-SOC-Demo/1.0'}
        )
        body = r.text.strip()

        # ← Garde-fou : le serveur renvoie parfois une page HTML d'erreur
        if r.status_code != 200 or not body.startswith('['):
            findings.append({'level': 'WARN', 'source': 'crt.sh',
                'title': f'Serveur indisponible (HTTP {r.status_code})',
                'detail': 'Réponse non-JSON reçue — crt.sh surchargé.',
                'action': 'Réessayer plus tard.'})
            return findings

        certs = r.json()
        # ... (logique de parsing identique)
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
            'title': 'Erreur après retries', 'detail': str(e), 'action': ''})
    return findings   
