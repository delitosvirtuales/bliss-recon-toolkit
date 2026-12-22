"""Captura la salida de los modulos y la guarda como Markdown, PDF o JSON."""
import contextlib
import datetime
import io
import json
import re
import sys
import textwrap
from pathlib import Path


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
    # Saca codigos de control que un servidor remoto pudiera colar
    return re.sub(r"\x1b\[[0-9;]*m|[\x00-\x08\x0b-\x1f\x7f]", "", tee.buf.getvalue()).strip()


def to_markdown(target, sections):
    out = [f"# Reporte Bliss: {target}", "",
           f"Generado: {datetime.datetime.now():%Y-%m-%d %H:%M}"]
    for title, text in sections:
        fence = "```"
        while fence in text:  # el contenido remoto no puede romper el bloque
            fence += "`"
        out += ["", f"## {title}", "", f"{fence}text", text, fence]
    return "\n".join(out) + "\n"


def to_pdf(text):
    """PDF minimo (Courier, A4) sin dependencias externas."""
    lines = []
    for line in text.splitlines():
        lines += textwrap.wrap(line, 90, replace_whitespace=False,
                               drop_whitespace=False) or [""]
    pages = [lines[i:i + 64] for i in range(0, len(lines), 64)] or [[""]]

    def esc(s):
        s = s.encode("cp1252", "replace").decode("latin-1")
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    n = len(pages)
    kids = " ".join(f"{4 + 2 * i} 0 R" for i in range(n))
    objs = ["<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [{kids}] /Count {n} >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"]
    for i, page in enumerate(pages):
        body = "BT /F1 9 Tf 12 TL 50 800 Td " + " ".join(f"({esc(l)}) Tj T*" for l in page) + " ET"
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                    f"/Resources << /Font << /F1 3 0 R >> >> /Contents {5 + 2 * i} 0 R >>")
        objs.append(f"<< /Length {len(body.encode('latin-1'))} >>\nstream\n{body}\nendstream")
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for num, obj in enumerate(objs, 1):
        offsets.append(len(pdf))
        pdf += f"{num} 0 obj\n{obj}\nendobj\n".encode("latin-1")
    xref = len(pdf)
    pdf += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    pdf += "".join(f"{o:010d} 00000 n \n" for o in offsets).encode()
    pdf += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(pdf)


def save(target, sections, fmt, folder):
    folder = Path(folder).expanduser()
    folder.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9.-]+", "_", target).strip("._")[:60] or "reporte"
    path = folder / f"{safe}_{datetime.datetime.now():%Y%m%d_%H%M%S_%f}.{fmt}"
    if fmt == "pdf":
        path.write_bytes(to_pdf(to_markdown(target, sections)))
    elif fmt == "json":
        path.write_text(json.dumps({
            "objetivo": target,
            "fecha": datetime.datetime.now().isoformat(timespec="seconds"),
            "resultados": [{"modulo": t, "salida": s.splitlines()} for t, s in sections],
        }, indent=2, ensure_ascii=False), encoding="utf-8")
    else:
        path.write_text(to_markdown(target, sections), encoding="utf-8")
    return path
