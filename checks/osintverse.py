
import json
import time
import os
import hashlib
from pathlib import Path

from config import OSINTVERSE_API_KEY, OSINTVERSE_MODE

if OSINTVERSE_MODE == "sandbox":

import logging

logger = logging.getLogger(__name__)


# ── Configuration ─────────────────────────────────────────────
# Sandbox (test) ou Live (production)
# Changez OSINTVERSE_MODE via env var : "sandbox" ou "live"
#OSINTVERSE_MODE = os.environ.get("OSINTVERSE_MODE", "sandbox")
#OSINTVERSE_API_KEY = os.environ.get("OSINTVERSE_API_KEY", "")

if OSINTVERSE_MODE == "sandbox":
    _BASE_URL = "https://osintverse.com/api/sandbox"
    _API_KEY = "ov_sandbox"
else:
    _BASE_URL = "https://apiv1.osintverse.com"
    _API_KEY = OSINTVERSE_API_KEY  # doit être défini



CACHE_FILE = Path(__file__).parent / ".osintverse_cache.json"
CACHE_TTL = 7 * 24 * 3600       # 7 jours (secondes)
CACHE_MAX_ENTRIES = 500          # limite de taille (anti-bloat)


def _cache_key(email: str) -> str:
    return hashlib.sha256(email.lower().strip().encode()).hexdigest()[:16]


def _load_cache() -> dict:
    if not CACHE_FILE.exists():
        return {}
    try:
        data = json.loads(CACHE_FILE.read_text())
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def _purge_expired(cache: dict) -> dict:
    """Supprimer les entrées dont le TTL est dépassé."""
    now = time.time()
    expired = [k for k, v in cache.items()
               if now - v.get("ts", 0) >= CACHE_TTL]
    for k in expired:
        del cache[k]
    if expired:
        logger.info(f"Cache OSINTverse: {len(expired)} entrée(s) expirée(s) purgée(s)")
    return cache


def _enforce_max_size(cache: dict) -> dict:
    """Si le cache dépasse CACHE_MAX_ENTRIES, supprimer les plus anciennes."""
    if len(cache) <= CACHE_MAX_ENTRIES:
        return cache
    # Trier par timestamp et garder les plus récentes
    sorted_entries = sorted(cache.items(), key=lambda x: x[1].get("ts", 0), reverse=True)
    removed = len(cache) - CACHE_MAX_ENTRIES
    for k, _ in sorted_entries[CACHE_MAX_ENTRIES:]:
        del cache[k]
    logger.info(f"Cache OSINTverse: {removed} entrée(s) supprimée(s) (max size)")
    return cache


def _save_cache(cache: dict):
    # 1. Purge des expirés (lazy eviction)
    cache = _purge_expired(cache)
    # 2. Limite de taille
    cache = _enforce_max_size(cache)
    # 3. Écriture sécurisée
    CACHE_FILE.write_text(json.dumps(cache, ensure_ascii=False))
    # 4. Permissions restreintes (owner only: rw)
    os.chmod(CACHE_FILE, 0o600)


def purge_osintverse_cache():
    """Purge complète manuelle."""
    if CACHE_FILE.exists():
        CACHE_FILE.unlink()
        logger.info("Cache OSINTverse: purge complète")


def purge_expired_only():
    """Purge uniquement les entrées expirées (callable via cron)."""
    cache = _load_cache()
    before = len(cache)
    _purge_expired(cache)
    if len(cache) != before:
        _save_cache(cache)



# ── Fonction principale ───────────────────────────────────────
def check_osintverse(email: str) -> list:
    """
    Recherche DeHashed via OSINTverse avec cache local sécurisé.
    """
    findings = []

    # ── 1. Cache hit ? ───────────────────────────────────────
    cache = _load_cache()
    key = _cache_key(email)

    if key in cache:
        entry = cache[key]
        age = time.time() - entry["ts"]
        if age < CACHE_TTL:
            logger.info(f"OSINTverse: cache hit ({int(age)}s)")
            return entry["findings"]
        # Expiré → on repasse à l'API (l'entrée sera remplacée à l'écriture)

    # ── 2. Appel API ─────────────────────────────────────────
    try:
        from osintverse import OSINTverse
    except ImportError:
        logger.warning("osintverse non installé — check ignoré")
        return findings

    try:
        client = OSINTverse(api_key=_API_KEY, base_url=_BASE_URL, timeout=60)
        search = client.search.create(
            provider="dehashed",
            input_type="email",
            query=email,
            wait=True,
        )

        if search.status != "completed":
            logger.info(f"OSINTverse: statut={search.status}")
            return findings

        matches = search.result.matches if search.result else []

        for m in matches:
            if isinstance(m, dict):
                db = m.get("database", "inconnu")
                leak_date = m.get("leak_date", "")
                pw = m.get("password")
                pw_hash = m.get("password_hash")
                phone = m.get("phone")
                ip = m.get("ip")
                name = m.get("name")
                username = m.get("username")
            else:
                db = getattr(m, "database", "inconnu")
                leak_date = getattr(m, "leak_date", "")
                pw = getattr(m, "password", None)
                pw_hash = getattr(m, "password_hash", None)
                phone = getattr(m, "phone", None)
                ip = getattr(m, "ip", None)
                name = getattr(m, "name", None)
                username = getattr(m, "username", None)

            if pw:
                level, title = "CRITIQUE", f"Mot de passe en clair trouvé dans '{db}'"
            elif pw_hash:
                level, title = "ELEVE", f"Hash de mot de passe trouvé dans '{db}'"
            else:
                level, title = "INFO", f"PII exposée dans '{db}'"

            detail = f"Base: {db} | Fuite: {leak_date}"
            if phone: detail += f" | Tél: {phone}"
            if ip: detail += f" | IP: {ip}"
            if name: detail += f" | Nom: {name}"

            findings.append({
                'level': level,
                'source': 'OSINTverse/DeHashed',
                'title': title,
                'detail': detail,
                'action': 'Changer immédiatement le mot de passe' if level == "CRITIQUE"
                           else 'Vérifier la réutilisation du mot de passe' if level == "ELEVE"
                           else 'Surveiller l\'exposition',
            })

        findings = findings[:5]

    except Exception as e:
        logger.error(f"OSINTverse check error: {e}")
        return [{'level': 'INFO', 'source': 'OSINTverse/DeHashed',
                 'title': "Erreur OSINTverse", 'detail': str(e), 'action': ''}]

    # ── 3. Écriture cache (avec purge auto) ──────────────────
    cache[key] = {"ts": time.time(), "findings": findings}
    _save_cache(cache)

    return findings   
