# checks/breachdirectory.py
import requests
import time

from config import RAPIDAPI_KEY

def check_bd(email, api_key):
    """BreachDirectory via RapidAPI — 10 req/mois gratuit."""
    headers = {
        "X-RapidAPI-Key": api_key,
        "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com"
    }
    try:
        r = requests.get(
            "https://breachdirectory.p.rapidapi.com/",
            params={"func": "auto", "term": email},
            headers=headers, timeout=30
        )
        if r.status_code == 200:
            results = []
            for item in r.json().get("result", []):
                results.append({
                    "censored": item.get("password", ""),
                    "sha1": item.get("sha1", ""),
                    "source": item.get("sources", "")
                })
            return results
    except Exception:
        pass
    return []

def dehash_bd(sha1_hash, api_key):
    """Crack SHA-1 via BreachDirectory dehash."""
    headers = {
        "X-RapidAPI-Key": api_key,
        "X-RapidAPI-Host": "breachdirectory.p.rapidapi.com"
    }
    try:
        time.sleep(1)  # obligatoire en free tier
        r = requests.get(
            "https://breachdirectory.p.rapidapi.com/",
            params={"func": "dehash", "term": sha1_hash},
            headers=headers, timeout=30
        )
        if r.status_code == 200:
            for item in r.json().get("result", []):
                pw = item.get("password", "")
                if pw:
                    return pw
    except Exception:
        pass
    return None
