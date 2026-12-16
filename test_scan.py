# Script de test indépendant de Flask
import sys
import os
import json

# On s'assure que le dossier de travail est dans le chemin système pour pouvoir importer app
sys.path.append(os.getcwd())

from app import run_scan

if __name__ == "__main__":
    test_email = "test@example.com"
    test_domain = "example.com"
    
    print(f"Lancement d'un scan de test hors-ligne pour: {test_email} / {test_domain}...\n")
    try:
        results = run_scan(test_email, test_domain)
        print(json.dumps(results, indent=4, ensure_ascii=False))
    except Exception as e:
        print(f"Erreur durant l'exécution du scan : {e}")
