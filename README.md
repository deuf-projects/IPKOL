# IPKOL SOC — Dmo Empreinte Numérique

Audit défensif gratuit identifiant les expositions critiques d'un email/domaine.

## Sources (100% gratuites)

| # | Source | Ce qu'elle détecte | Clé ? |
|---|--------|-------------------|-------|
| 1 | BreachDirectory | Credentials / mdp en clair | RapidAPI (50 req/j) |
| 2 | LeakCheck.io | Fuites complémentaires | API (10 req/j) |
| 3 | DNS (dnspython) | SPF / DMARC absents ou faibles | Non |
| 4 | crt.sh | Sous-domaines exposés | Non |
| 5 | dnstwist | Typosquatting (domaines proches) | Non |
| 6 | VirusTotal | Domaine malveillant / phishing | API gratuite (4 req/min) |
| 7 | HudsonRock Cavalier | PC infectés infostealer | Non |
| 8 | Shodan InternetDB | Ports ouverts, CVE, services exposés | Non |

## Lancer en local

```bash
pip install -r requirements.txt 
export BREACHDIR_API_KEY="..."
export LEAKCHECK_API_KEY="..."
export VIRUSTOTAL_API_KEY="..."
python app.py
# → http://localhost:5000   