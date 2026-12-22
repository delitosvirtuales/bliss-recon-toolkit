#!/usr/bin/env python3
"""Bliss Recon Toolkit. Uso solo en sistemas propios o con autorizacion."""
import sys

try:
    from bliss.cli import main
except ImportError as e:
    sys.exit(f"Falta una dependencia ({e.name}). Ejecuta: pip install -r requirements.txt")

if __name__ == "__main__":
    sys.exit(main())
