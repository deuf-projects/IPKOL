
import requests
import os

from config import VIRUSTOTAL_API_KEY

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

