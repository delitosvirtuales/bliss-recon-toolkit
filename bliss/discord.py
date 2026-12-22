"""Envio de reportes al webhook de Discord configurado por el usuario."""
import json

import requests

from .config import WEBHOOK_RE

MAX_BYTES = 8 * 1024 * 1024


def send(webhook, path, target):
    if not WEBHOOK_RE.match(webhook or ""):
        print("[!] No hay un webhook valido. Configuralo en Ajustes.")
        return False
    if path.stat().st_size > MAX_BYTES:
        print("[!] El reporte es demasiado grande para Discord (max 8 MB).")
        return False
    payload = {"content": f"Reporte Bliss: {target}"[:1900],
               "allowed_mentions": {"parse": []}}
    try:
        with path.open("rb") as f:
            r = requests.post(webhook, data={"payload_json": json.dumps(payload)},
                              files={"files[0]": (path.name, f)}, timeout=20,
                              allow_redirects=False)
    except requests.RequestException as e:
        # No se imprime e: incluiria la URL secreta del webhook
        print(f"[!] No se pudo conectar con Discord ({type(e).__name__}).")
        print("[i] Solucion: revisa tu internet y volve a intentar.")
        return False
    if r.status_code not in (200, 204):
        print(f"[!] Discord rechazo el envio (status {r.status_code}).")
        tips = {401: "el webhook ya no es valido: crea otro y guardalo en Ajustes.",
                404: "el webhook fue borrado: crea otro y guardalo en Ajustes.",
                413: "el archivo es muy grande: genera un reporte mas chico.",
                429: "demasiados envios: espera un minuto."}
        print(f"[i] Solucion: {tips.get(r.status_code, 'proba de nuevo en unos minutos.')}")
        return False
    print("[OK] Reporte enviado a Discord.")
    return True
