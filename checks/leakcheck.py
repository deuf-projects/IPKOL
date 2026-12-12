import requests
from config import LEAKCHECK_API_KEY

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

