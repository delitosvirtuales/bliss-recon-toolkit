"""Ajustes persistentes. Se guardan fuera del repo para no subir el webhook a GitHub."""
import json
import os
import re
from pathlib import Path

HOME_DIR = Path(os.environ.get("BLISS_HOME") or Path.home() / ".bliss-toolkit")
SETTINGS_FILE = HOME_DIR / "settings.json"

DEFAULTS = {
    "discord_webhook": "",
    "discord_envio": "preguntar",      # nunca | preguntar | siempre
    "formato_reporte": "md",           # md | pdf | json
    "carpeta_reportes": str(HOME_DIR / "reportes"),
    "actualizaciones": "auto",         # auto | preguntar | no
    "limite_busqueda": 300,            # nombres/rutas a probar en subs y dirs
    "colores": True,
    "modo_simple": False,              # sin logo ni adornos (lectores de pantalla)
}

CHOICES = {
    "discord_envio": ("nunca", "preguntar", "siempre"),
    "formato_reporte": ("md", "pdf", "json"),
    "actualizaciones": ("auto", "preguntar", "no"),
}

WEBHOOK_RE = re.compile(
    r"^https://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+$")


def load():
    data = dict(DEFAULTS)
    try:
        saved = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        data.update({k: v for k, v in saved.items() if k in DEFAULTS})
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError):
        print(f"[!] {SETTINGS_FILE} esta dañado; uso los valores por defecto.")
    return data


def save(data):
    HOME_DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(SETTINGS_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def set_value(key, value):
    """Valida y guarda un ajuste. Lanza ValueError si no es valido."""
    if key not in DEFAULTS:
        raise ValueError(f"Ajuste desconocido: {key}")
    value = value.strip()
    if key == "limite_busqueda":
        if not (value.isdecimal() and 1 <= int(value) <= 5000):
            raise ValueError("Escribi un numero entre 1 y 5000.")
        value = int(value)
    elif isinstance(DEFAULTS[key], bool):
        if value.lower() not in ("si", "sí", "no"):
            raise ValueError("Escribi 'si' o 'no'.")
        value = value.lower() != "no"
    elif key in CHOICES and value not in CHOICES[key]:
        raise ValueError(f"Opciones: {', '.join(CHOICES[key])}")
    elif key == "discord_webhook" and value and not WEBHOOK_RE.match(value):
        raise ValueError("No parece un webhook de Discord.")
    elif key == "carpeta_reportes" and not value:
        raise ValueError("La carpeta no puede estar vacia.")
    data = load()
    data[key] = value
    save(data)


def shown(key, value):
    """Valor para mostrar en pantalla (el webhook es secreto)."""
    if key == "discord_webhook":
        return "configurado (oculto)" if value else "sin configurar"
    if isinstance(value, bool):
        return "si" if value else "no"
    return value
