"""Reporte PDF con diseño propio, sin dependencias externas."""
import datetime
import struct
import textwrap
import zlib
from pathlib import Path

from .severity import LABELS, findings, level

ROOT = Path(__file__).resolve().parent.parent

NAVY, CYAN, VIOLET = (13, 17, 36), (0, 214, 255), (150, 100, 255)
TEXT, MUTED, WHITE = (35, 40, 55), (115, 122, 140), (255, 255, 255)
# nivel: (color de texto, fondo)
STYLES = {"critico": ((190, 20, 35), (255, 228, 230)),
          "aviso": ((175, 95, 0), (255, 242, 214)),
          "ok": ((20, 130, 70), (228, 246, 234)),
          "solucion": ((25, 90, 190), (228, 238, 255)),
          "info": (TEXT, None)}


def _png_rgb(data):
    """Devuelve (ancho, alto, pixeles RGB) de un PNG de 8 bits no entrelazado."""
    pos, idat, palette, header = 8, b"", b"", None
    while pos < len(data):
        size, kind = struct.unpack(">I4s", data[pos:pos + 8])
        chunk = data[pos + 8:pos + 8 + size]
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", chunk)
        elif kind == b"PLTE":
            palette = chunk
        elif kind == b"IDAT":
            idat += chunk
        pos += 12 + size
    width, height, depth, color, _, _, interlace = header
    if depth != 8 or interlace or width * height > 4_000_000:
        raise ValueError("PNG no soportado")
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color]
    raw, stride = zlib.decompress(idat), width * bpp
    prev, rows = bytearray(stride), []
    for y in range(height):
        start = y * (stride + 1)
        kind, row = raw[start], bytearray(raw[start + 1:start + 1 + stride])
        for i in range(stride):
            a = row[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if kind == 1:
                row[i] = (row[i] + a) & 255
            elif kind == 2:
                row[i] = (row[i] + b) & 255
            elif kind == 3:
                row[i] = (row[i] + (a + b) // 2) & 255
            elif kind == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                row[i] = (row[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(row)
        prev = row
    pixels = b"".join(rows)
    if color == 2:
        return width, height, pixels
    out = bytearray(width * height * 3)
    for n in range(width * height):
        px = pixels[n * bpp:(n + 1) * bpp]
        if color == 3:
            rgb = palette[px[0] * 3:px[0] * 3 + 3]
        elif color in (0, 4):
            rgb = bytes([px[0]] * 3)
        else:
            rgb = px[:3]
        if color in (4, 6):  # transparencia sobre el fondo oscuro
            alpha = px[-1]
            rgb = bytes((v * alpha + bg * (255 - alpha)) // 255 for v, bg in zip(rgb, NAVY))
        out[n * 3:n * 3 + 3] = rgb
    return width, height, bytes(out)


def _image(path):
    """(ancho, alto, objeto PDF) del logo, o None si no se puede usar."""
    try:
        data = path.read_bytes()
        if data.startswith(b"\x89PNG"):
            w, h, pixels = _png_rgb(data)
            body, filt, space = zlib.compress(pixels), "FlateDecode", "DeviceRGB"
        elif data.startswith(b"\xff\xd8"):  # JPEG (aunque se llame .png)
            pos = 2
            while data[pos + 1] not in (0xC0, 0xC1, 0xC2):
                pos += 2 + struct.unpack(">H", data[pos + 2:pos + 4])[0]
            h, w = struct.unpack(">HH", data[pos + 5:pos + 9])
            space = {1: "DeviceGray", 3: "DeviceRGB"}[data[pos + 9]]
            body, filt = data, "DCTDecode"
        else:
            return None
    except Exception:  # sin logo o imagen rara: se usa el logo dibujado
        return None
    head = (f"<< /Type /XObject /Subtype /Image /Width {w} /Height {h} /ColorSpace /{space} "
            f"/BitsPerComponent 8 /Filter /{filt} /Length {len(body)} >>\nstream\n")
    return w, h, head.encode() + body + b"\nendstream"


def _rgb(c):
    return " ".join(f"{v / 255:.3f}" for v in c)


def _rect(x, y, w, h, color):
    return f"{_rgb(color)} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f"


def _text(x, y, s, size=9, font="F1", color=TEXT):
    s = s.encode("cp1252", "replace").decode("latin-1")
    s = s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return f"BT /{font} {size} Tf {_rgb(color)} rg {x:.1f} {y:.1f} Td ({s}) Tj ET"


class _Doc:
    def __init__(self):
        self.pages, self.y = [[]], 800

    def add(self, *ops):
        self.pages[-1] += ops

    def space(self, height):
        if self.y - height < 55:
            self.pages.append([_rect(0, 834, 595, 8, NAVY), _rect(0, 832, 595, 2, CYAN)])
            self.y = 800
        self.y -= height

    def line(self, text, kind):
        color, back = STYLES[kind]
        for part in textwrap.wrap(text, 92, replace_whitespace=False,
                                  drop_whitespace=False) or [""]:
            self.space(12)
            if back:
                self.add(_rect(40, self.y - 3, 515, 12, back), _rect(40, self.y - 3, 3, 12, color))
            self.add(_text(49, self.y, part, 8.5, "F1" if kind == "info" else "F3", color))

    def title(self, text, color=VIOLET):
        self.space(62)  # evita titulos sueltos al final de la hoja
        self.y += 36
        self.add(_rect(40, self.y - 5, 5, 17, color), _text(53, self.y, text, 13, "F2", NAVY),
                 _rect(40, self.y - 9, 515, 0.6, (210, 214, 225)))
        self.y -= 10


def _header(doc, target, logo):
    doc.add(_rect(0, 702, 595, 140, NAVY), _rect(0, 698, 297, 4, CYAN), _rect(297, 698, 298, 4, VIOLET))
    if logo:
        w, h = logo[0], logo[1]
        scale = min(190 / w, 100 / h)
        doc.add(f"q {w * scale:.1f} 0 0 {h * scale:.1f} {555 - w * scale:.1f} "
                f"{772 - h * scale / 2:.1f} cm /Logo Do Q")
    else:  # escudo dibujado
        doc.add(f"{_rgb(CYAN)} rg 505 808 m 545 795 l 545 765 l 541 745 525 730 505 722 c "
                f"485 730 469 745 465 765 c 465 795 l f", _text(494, 757, "B", 32, "F2", NAVY))
    short = target if len(target) <= 30 else target[:27] + "..."
    doc.add(_text(40, 796, "BLISS", 34, "F2", CYAN), _text(40, 776, "RECON TOOLKIT", 11, "F2", VIOLET),
            _text(40, 744, f"Reporte de {short}", 16, "F2", WHITE),
            _text(40, 722, f"{datetime.datetime.now():%d/%m/%Y %H:%M}", 9, "F1", (170, 180, 200)))
    doc.y = 680


def to_pdf(target, sections, logo_path=None):
    logo = _image(Path(logo_path) if logo_path else ROOT / "banner.png")
    doc = _Doc()
    _header(doc, target, logo)

    found = findings(sections)
    doc.y = 625
    for i, kind in enumerate(LABELS):
        color, back = STYLES[kind]
        x = 40 + i * 176
        doc.add(_rect(x, doc.y, 163, 55, back), _rect(x, doc.y + 51, 163, 4, color),
                _text(x + 12, doc.y + 18, str(sum(f[0] == kind for f in found)), 24, "F2", color),
                _text(x + 70, doc.y + 22, LABELS[kind], 11, "F2", color))
    doc.y -= 8

    critical = [f for f in found if f[0] == "critico"]
    if critical:
        doc.title("Atencion urgente", STYLES["critico"][0])
        for _, module, line in critical:
            doc.line(f"{module}: {line}", "critico")
    for module, text in sections:
        doc.title(module)
        for line in text.splitlines():
            if not line.startswith("--- "):
                doc.line(line, level(line))

    total = len(doc.pages)
    for n, page in enumerate(doc.pages, 1):
        page += [_rect(40, 40, 515, 0.6, (210, 214, 225)),
                 _text(40, 27, "Bliss Recon Toolkit  |  Solo sistemas propios o autorizados", 8, "F1", MUTED),
                 _text(505, 27, f"{n} / {total}", 8, "F1", MUTED)]

    fonts = ["Courier", "Helvetica-Bold", "Courier-Bold"]
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", None]
    objs += [f"<< /Type /Font /Subtype /Type1 /BaseFont /{f} /Encoding /WinAnsiEncoding >>".encode()
             for f in fonts]
    xobject = ""
    if logo:
        objs.append(logo[2])
        xobject = f"/XObject << /Logo {len(objs)} 0 R >>"
    res = f"<< /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> {xobject} >>"
    kids = []
    for page in doc.pages:
        body = zlib.compress("\n".join(page).encode("latin-1"))
        num = len(objs) + 1
        kids.append(f"{num} 0 R")
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources {res} "
                    f"/Contents {num + 1} 0 R >>".encode())
        objs.append(f"<< /Length {len(body)} /Filter /FlateDecode >>\nstream\n".encode()
                    + body + b"\nendstream")
    objs[1] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>".encode()

    pdf, offsets = bytearray(b"%PDF-1.4\n"), []
    for num, obj in enumerate(objs, 1):
        offsets.append(len(pdf))
        pdf += f"{num} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(pdf)
    pdf += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    pdf += "".join(f"{o:010d} 00000 n \n" for o in offsets).encode()
    pdf += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(pdf)
