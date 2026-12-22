"""Actualizaciones desde el repo oficial de GitHub.

Instalacion con git: fast-forward (nunca pisa cambios locales).
Instalacion por ZIP: compara el archivo VERSION y descarga los archivos nuevos.
"""
import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import requests

REPO = "delitosvirtuales/bliss-recon-toolkit"
BRANCH = "main"
ROOT = Path(__file__).resolve().parent.parent
MANAGED = ("main.py", "VERSION", "requirements.txt", "README.md", "LICENSE", "bliss", "tests")


def _git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True,
                          text=True, timeout=30, check=True,
                          env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}).stdout.strip()


def version():
    try:
        return (ROOT / "VERSION").read_text().strip()
    except OSError:
        return "0"


def _number(v):
    return tuple(int(x) for x in v.strip().split("."))


def check():
    """Devuelve 'git', 'zip' o None segun haya una actualizacion."""
    if (ROOT / ".git").exists():
        origin = _git("remote", "get-url", "origin").removesuffix("/").removesuffix(".git")
        if not origin.endswith((f"github.com/{REPO}", f"github.com:{REPO}")):
            return None  # fork: no se toca
        if _git("rev-parse", "--abbrev-ref", "HEAD") != BRANCH:
            return None
        _git("fetch", "--quiet", "origin", BRANCH)
        return "git" if int(_git("rev-list", "--count", "HEAD..FETCH_HEAD")) else None
    r = requests.get(f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/VERSION", timeout=6)
    if r.status_code != 200:
        return None
    return "zip" if _number(r.text) > _number(version()) else None


def _apply_zip():
    r = requests.get(f"https://codeload.github.com/{REPO}/zip/refs/heads/{BRANCH}", timeout=30)
    r.raise_for_status()
    with tempfile.TemporaryDirectory() as tmp:
        zipfile.ZipFile(io.BytesIO(r.content)).extractall(tmp)
        new = next(Path(tmp).iterdir())
        for py in new.rglob("*.py"):  # si algo no compila, no se instala nada
            compile(py.read_bytes(), str(py), "exec")
        for name in MANAGED:
            src = new / name
            if src.is_dir():
                shutil.copytree(src, ROOT / name, dirs_exist_ok=True)
            elif src.exists():
                shutil.copy2(src, ROOT / name)


def apply(kind):
    if kind == "git":
        if _git("status", "--porcelain", "--untracked-files=no"):
            print("[i] Tenes cambios locales: actualiza a mano con 'git pull'.")
            return False
        _git("merge", "--ff-only", "--quiet", "FETCH_HEAD")
    else:
        _apply_zip()
    return True


def run(mode, ask=input, restart=True):
    """Busca e instala segun el modo (auto | preguntar | no)."""
    if mode == "no":
        return
    try:
        kind = check()
        if not kind:
            return
        if mode == "preguntar" and ask("Hay una actualizacion. ¿Instalar? (s/n): ").lower() != "s":
            return
        if not apply(kind):
            return
    except Exception as e:  # sin internet o sin git: se sigue con la version actual
        print(f"[i] No se pudo actualizar ({type(e).__name__}).")
        return
    print("[OK] Toolkit actualizado. Si hay dependencias nuevas: pip install -r requirements.txt")
    if restart:
        sys.stdout.flush()
        os.execv(sys.executable, [sys.executable, str(ROOT / "main.py"), *sys.argv[1:]])
