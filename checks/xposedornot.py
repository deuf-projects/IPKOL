# ─── Check 1 : xposedornot ───
import requests

def check_xon(email):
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
