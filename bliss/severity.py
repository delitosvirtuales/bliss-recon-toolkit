"""Clasifica cada linea de resultado por gravedad."""
import re

LABELS = {"critico": "Criticos", "aviso": "Avisos", "ok": "Correctos"}

_CRITICAL = re.compile(r"CRITICO|VULNERABLE|EXPIRADO|\[!\] RIESGO:|CVEs conocidos asociados|"
                       r"Severidad: (?:CRITICAL|HIGH)")
_WARNING = re.compile(r"\[!\]|\[FALTA\]|RIESGOSO")


def level(line):
    """critico | aviso | ok | solucion | info"""
    if line.startswith("[i] Solucion:"):
        return "solucion"
    if _CRITICAL.search(line):
        return "critico"
    if _WARNING.search(line):
        return "aviso"
    if "[OK]" in line or line.strip().endswith(": OK"):
        return "ok"
    return "info"


def findings(sections):
    """Lista de (nivel, modulo, linea) sin las lineas informativas."""
    return [(level(line), title, line.strip())
            for title, text in sections for line in text.splitlines()
            if level(line) in LABELS]
