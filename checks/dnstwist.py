
import dnstwist


# ─── Check 5 : dnstwist (timeout 45s) ───
def check_dnstwist(domain):
    findings = []
    try:
        #import dnstwist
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
