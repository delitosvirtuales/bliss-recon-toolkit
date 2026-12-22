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


def header(cfg, version):
    if cfg["modo_simple"]:
        print(f"Bliss Recon Toolkit {version}")
    else:
        print(f"\n╔{'═' * 38}╗\n║{'BLISS  ·  recon toolkit ' + version:^38}║\n╚{'═' * 38}╝")
    print("Usa esto solo en sistemas propios o con autorizacion.")
    print("*** Prueba de actualizacion OK ***")


def menu(tools):
    category = None
    for number, tool in enumerate(tools, 1):
        if tool.category != category:
            category = tool.category
            print(f"\n{category.upper()}")
        print(f" {number:>2}) {tool.title}")
    print("\n  r) Reporte completo   a) Ajustes")
    print("  u) Buscar actualizaciones   0) Salir")
    print("  Tambien podes escribir una palabra para buscar. '?5' explica la opcion 5.")
