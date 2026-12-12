"""
IPKOL SOC — Démo Empreinte Numérique
Usage défensif et pédagogique uniquement.
Licence MIT
"""
import os
import json
import time
import socket
from datetime import datetime

import requests
from flask import Flask, jsonify, render_template, request
import os

# ─── Helpers ───
def get_secret(name):
    """Lit un secret depuis os.environ (local) ou Colab Secrets (web UI)."""
    if name in os.environ:
        return os.environ[name]
    else:
        raise ValueError(
            f"Secret '{name}' introuvable. "
            f"Définez-le dans votre .env ou dans Render Secrets."
        )


VIRUSTOTAL_API_KEY = get_secret("VIRUSTOTAL_API_KEY")
RAPIDAPI_KEY = get_secret("RAPIDAPI_KEY")
BREACHDIR_API_KEY = get_secret("BREACHDIR_API_KEY")
LEAKCHECK_API_KEY = get_secret("LEAKCHECK_API_KEY")
OSINTVERSE_API_KEY = get_secret("OSINTVERSE_API_KEY")
OSINTVERSE_MODE = get_secret("OSINTVERSE_MODE")

