"""Colores, menu por categorias y busqueda."""
import os
import re
import sys

COLORS = {"[OK]": "32", "[+]": "32", "[!]": "33", "[i]": "36", "[FALTA]": "31"}


class ColorOut:
    """Colorea las marcas de estado. El texto sigue diciendo lo mismo sin color."""

    def __init__(self, real):
        self.real = real

    def write(self, s):
        self.real.write(re.sub(r"\[(?:OK|\+|!|i|FALTA)\]",
                               lambda m: f"\033[{COLORS[m[0]]}m{m[0]}\033[0m", s))
        return len(s)

    def __getattr__(self, name):
        return getattr(self.real, name)


def setup(cfg):
    real = sys.stdout.real if isinstance(sys.stdout, ColorOut) else sys.stdout
    use = cfg["colores"] and not cfg["modo_simple"] and real.isatty() and "NO_COLOR" not in os.environ
    if use and os.name == "nt":
        os.system("")  # activa colores ANSI en Windows
    sys.stdout = ColorOut(real) if use else real


LOGO = ("█▀▄ █   █ █▀▀ █▀▀",
        "█▀▄ █   █ ▀▀█ ▀▀█",
        "▀▀  ▀▀▀ ▀ ▀▀▀ ▀▀▀")
GRADIENT = (51, 75, 135)          # cian -> violeta
CATEGORY_COLORS = (45, 78, 214, 176)
WIDTH = 40


def paint(text, color, bold=False):
    """Colorea solo si los colores estan activos."""
    if not isinstance(sys.stdout, ColorOut):
        return text
    return f"\033[{'1;' if bold else ''}38;5;{color}m{text}\033[0m"


def header(cfg, version):
    if cfg["modo_simple"]:
        print(f"Bliss Recon Toolkit {version}")
        print("Usa esto solo en sistemas propios o con autorizacion.")
        return
    print()
    for line, color in zip(LOGO, GRADIENT):
        print("  " + paint(line, color, True))
    print("  " + paint("recon toolkit", 250) + paint(f"  v{version}", 141))
    print(paint("━" * WIDTH, 61))
    print(paint("  Solo sistemas propios o autorizados.", 244))


def menu(tools, simple=False):
    colors = iter(CATEGORY_COLORS * 2)
    category, color = None, 45
    for number, tool in enumerate(tools, 1):
        if tool.category != category:
            category, color = tool.category, next(colors)
            title = category.upper()
            if simple:
                print(f"\n{title}")
            else:
                line = "─" * max(2, WIDTH - len(title) - 4)
                print(f"\n{paint('▌', color)} {paint(title, color, True)} {paint(line, 238)}")
        print(f"  {paint(f'{number:>2}', color, True)}  {tool.title}")
    print()
    if not simple:
        print(paint("━" * WIDTH, 61))
    for key, label in (("r", "Reporte completo"), ("a", "Ajustes"),
                       ("u", "Buscar actualizaciones"), ("0", "Salir")):
        print(f"  {paint(f'{key:>2}', 141, True)}  {label}")
    print(paint("  Escribi una palabra para buscar.", 244))
    print(paint("  ?5 explica la opcion 5.", 244))
