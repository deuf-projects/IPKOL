# ─── Check 7 : HudsonRock ───
import requests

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
