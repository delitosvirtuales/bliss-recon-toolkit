"""CVEs y hashes."""
import re

import requests

from .common import _linea

HASH_PATTERNS = [
    (r"^[a-f0-9]{32}$", "MD5 o NTLM (32 hex chars, ambiguo sin contexto)"),
    (r"^[a-f0-9]{40}$", "SHA1"),
    (r"^[a-f0-9]{64}$", "SHA256"),
    (r"^[a-f0-9]{128}$", "SHA512"),
    (r"^\$2[aby]\$.{56}$", "bcrypt"),
    (r"^\$1\$.{0,8}\$.{22}$", "MD5 crypt (Unix)"),
    (r"^\$6\$.{0,16}\$.{86}$", "SHA512 crypt (Unix)"),
    (r"^[A-Fa-f0-9]{56}$", "SHA224"),
]


def cve_lookup(keyword, limit=10):
    """Busca CVEs relacionados a un producto/keyword via API publica de NVD."""
    _linea(f"CVEs relacionados a '{keyword}'")
    try:
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": keyword, "resultsPerPage": limit},
            timeout=15,
        )
        r.raise_for_status()
        data = r.json()
    except requests.RequestException as e:
        print(f"[!] Error consultando NVD: {e}")
        return

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        print("No se encontraron CVEs para ese termino.")
        return

    for v in vulns:
        cve = v.get("cve", {})
        cve_id = cve.get("id")
        descs = cve.get("descriptions", [])
        desc_en = next((d["value"] for d in descs if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {})
        severidad = "N/A"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics:
                severidad = (metrics[key][0]["cvssData"].get("baseSeverity")
                             or metrics[key][0].get("baseSeverity", "N/A"))
                break
        print(f"\n{cve_id} | Severidad: {severidad}")
        print(f"{desc_en[:200]}...")


def hash_identify(hash_str):
    """Identifica el tipo probable de un hash por longitud/patron. No crackea nada."""
    hash_str = hash_str.strip()
    _linea(f"Identificacion de hash")
    print(f"Input: {hash_str}")
    coincidencias = [nombre for patron, nombre in HASH_PATTERNS if re.match(patron, hash_str, 0 if patron.startswith(r"^\$") else re.IGNORECASE)]

    if coincidencias:
        print("Posibles tipos:")
        for c in coincidencias:
            print(f"  - {c}")
    else:
        print("No coincide con ningun patron conocido (puede ser un hash custom o salted).")
