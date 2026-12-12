# ─── Check 3 : DNS SPF / DMARC ───

import dns.resolver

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

