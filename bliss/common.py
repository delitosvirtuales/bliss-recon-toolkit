"""Utilidades compartidas."""
import requests
from urllib.parse import urlparse

def _linea(titulo):
    print(f"\n--- {titulo} ---")


def _normalize_url(target):
    if not target.startswith(("http://", "https://")):
        return f"https://{target}"
    return target


def _host(target):
    """Devuelve solo el host, aunque se pegue una URL completa."""
    url = target if "://" in target else f"//{target}"
    return urlparse(url).hostname or target


def fetch_wordlist(url, limit=None):
    """Descarga una wordlist desde GitHub (raw) y la devuelve como lista de palabras."""
    try:
        r = requests.get(url, timeout=15)
        r.raise_for_status()
    except requests.RequestException as e:
        print(f"[!] No se pudo descargar la wordlist: {e}")
        return []

    words = [w.strip() for w in r.text.splitlines() if w.strip() and not w.startswith("#")]
    if limit:
        words = words[:limit]
    return words
