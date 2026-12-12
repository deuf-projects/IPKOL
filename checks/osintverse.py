"""
Check OSINTverse — DeHashed (breach data / PII / mdp)
Usage défensif et pédagogique uniquement.
"""

import os
import logging

logger = logging.getLogger(__name__)

# ── Configuration ──
# Sandbox (test) ou Live (production)
# Changez OSINTVERSE_MODE via env var : "sandbox" ou "live"
OSINTVERSE_MODE = os.environ.get("OSINTVERSE_MODE", "sandbox")
OSINTVERSE_API_KEY = os.environ.get("OSINTVERSE_API_KEY", "")

if OSINTVERSE_MODE == "sandbox":
    _BASE_URL = "https://osintverse.com/api/sandbox"
    _API_KEY = "ov_sandbox"
else:
    _BASE_URL = "https://apiv1.osintverse.com"
    _API_KEY = OSINTVERSE_API_KEY  # doit être défini


def check_osintverse(email: str) -> list:
    """
    Recherche DeHashed via OSINTverse.
    Retourne une liste de findings compatibles avec le scoring de run_scan().
    """
    findings = []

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
            # Extraire les champs (structure dict-like ou object)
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

            # ── Déterminer le level selon la sévérité ──
            if pw:
                level = "CRITIQUE"
                title = f"Mot de passe en clair trouvé dans '{db}'"
                detail = f"Base: {db} | Fuite: {leak_date}"
            elif pw_hash:
                level = "ELEVE"
                title = f"Hash de mot de passe trouvé dans '{db}'"
                detail = f"Base: {db} | Fuite: {leak_date}"
            else:
                level = "INFO"
                title = f"PII exposée dans '{db}'"
                detail = f"Base: {db} | Fuite: {leak_date}"
                if phone:
                    detail += f" | Tél: {phone}"
                if ip:
                    detail += f" | IP: {ip}"
                if name:
                    detail += f" | Nom: {name}"

            findings.append({
                'level': level,
                'source': 'OSINTverse/DeHashed',
                'title': title,
                'detail': detail,
                'action': 'Changer immédiatement le mot de passe' if level == 'CRITIQUE'
                           else 'Vérifier la réutilisation du mot de passe' if level == 'ELEVE'
                           else 'Surveiller l\'exposition',
            })

        # Limiter pour éviter un score inflationniste (max 5 findings)
        return findings[:5]

    except Exception as e:
        logger.error(f"OSINTverse check error: {e}")
        return [{'level': 'INFO', 'source': 'OSINTverse/DeHashed',
                 'title': "Erreur OSINTverse", 'detail': str(e), 'action': ''}]
