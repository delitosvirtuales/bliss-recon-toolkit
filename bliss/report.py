"""Captura la salida de los modulos y la guarda como Markdown, PDF o JSON."""
import contextlib
import datetime
import io
import json
import re
import sys
import textwrap
from pathlib import Path

from .hints import hints_for
from .pdf import to_pdf
from .severity import LABELS, findings, level


class _Tee(io.TextIOBase):
    def __init__(self, real):
        self.real, self.buf = real, io.StringIO()

    def write(self, s):
        self.real.write(s)
        self.buf.write(s)
        return len(s)

    def flush(self):
        self.real.flush()


def run_captured(func, *args, **kwargs):
    """Ejecuta func mostrando la salida y devolviendola tambien como texto."""
    tee = _Tee(sys.stdout)
    with contextlib.redirect_stdout(tee):
        try:
            func(*args, **kwargs)
        except Exception as e:  # un modulo roto no debe cortar el resto
            print(f"[!] El modulo fallo: {type(e).__name__}: {e}")
        for hint in hints_for(tee.buf.getvalue()):
            print(f"[i] Solucion: {hint}")
    # Saca codigos de control que un servidor remoto pudiera colar
    return re.sub(r"\x1b\[[0-9;]*m|[\x00-\x08\x0b-\x1f\x7f]", "", tee.buf.getvalue()).strip()


LOGO_URL = "https://raw.githubusercontent.com/delitosvirtuales/bliss-recon-toolkit/main/banner.png"
ICONS = {"critico": "🔴", "aviso": "🟠", "ok": "🟢"}


def to_markdown(target, sections):
    found = findings(sections)
    out = [f"![Bliss Recon Toolkit]({LOGO_URL})", "",
           f"# 🛡️ Reporte Bliss: `{target.replace('`', '')}`", "",
           f"**Generado:** {datetime.datetime.now():%Y-%m-%d %H:%M}", "",
           "## Resumen", "", "| Nivel | Cantidad |", "|---|---|"]
    out += [f"| {ICONS[k]} {LABELS[k]} | {sum(f[0] == k for f in found)} |" for k in ICONS]
    for kind in ("critico", "aviso"):
        items = [f for f in found if f[0] == kind]
        if items:
            out += ["", f"## {ICONS[kind]} {LABELS[kind]}", ""]
            # entre comillas invertidas: el texto remoto no se interpreta
            out += [f"- **{title}:** `{line.replace('`', '')}`" for _, title, line in items]
    for title, text in sections:
        fence = "```"
        while fence in text:  # el contenido remoto no puede romper el bloque
            fence += "`"
        out += ["", f"## {title}", "", f"{fence}text", text, fence]
    out += ["", "---", "*Generado con Bliss Recon Toolkit. Solo para sistemas propios o autorizados.*"]
    return "\n".join(out) + "\n"


def save(target, sections, fmt, folder):
    folder = Path(folder).expanduser()
    folder.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9.-]+", "_", target).strip("._")[:60] or "reporte"
    path = folder / f"{safe}_{datetime.datetime.now():%Y%m%d_%H%M%S_%f}.{fmt}"
    if fmt == "pdf":
        path.write_bytes(to_pdf(target, sections))
    elif fmt == "json":
        found = findings(sections)
        path.write_text(json.dumps({
            "herramienta": "Bliss Recon Toolkit",
            "objetivo": target,
            "fecha": datetime.datetime.now().isoformat(timespec="seconds"),
            "resumen": {k: sum(f[0] == k for f in found) for k in ICONS},
            "resultados": [{"modulo": t, "salida": [
                {"nivel": level(line), "texto": line} for line in s.splitlines()]}
                for t, s in sections],
        }, indent=2, ensure_ascii=False), encoding="utf-8")
    else:
        path.write_text(to_markdown(target, sections), encoding="utf-8")
    return path
