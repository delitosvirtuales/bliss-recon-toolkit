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
        remote = _git("ls-remote", "origin", f"refs/heads/{BRANCH}").split()
        if not remote:
            return None
        try:  # si ya tengo ese commit, no hay nada nuevo
            _git("merge-base", "--is-ancestor", remote[0], "HEAD")
            return None
        except subprocess.CalledProcessError:
            return "git"
    r = requests.get(f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/VERSION", timeout=6)
    if r.status_code != 200:
        return None
    return "zip" if _number(r.text) > _number(version()) else None


def _download():
    r = requests.get(f"https://codeload.github.com/{REPO}/zip/refs/heads/{BRANCH}",
                     timeout=30, stream=True)
    r.raise_for_status()
    data = bytearray()
    for chunk in r.iter_content(16384):
        data += chunk
        print(f"\r  {len(data) / 1024:.0f} KB descargados", end="", flush=True)
    print()
    return bytes(data)


def _apply_zip():
    """Instala el ZIP y devuelve la lista de archivos que cambiaron."""
    data = _download()
    changed = []
    with tempfile.TemporaryDirectory() as tmp:
        zipfile.ZipFile(io.BytesIO(data)).extractall(tmp)
        new = next(Path(tmp).iterdir())
        for py in new.rglob("*.py"):  # si algo no compila, no se instala nada
            compile(py.read_bytes(), str(py), "exec")
        print("[3/3] Instalando...")
        for name in (*MANAGED, "CHANGELOG.md"):
            src = new / name
            files = src.rglob("*") if src.is_dir() else [src]
            for f in files:
                if not f.is_file() or "__pycache__" in f.parts:
                    continue
                dest = ROOT / f.relative_to(new)
                if not dest.exists() or dest.read_bytes() != f.read_bytes():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(f, dest)
                    changed.append(f"- {f.relative_to(new)}")
    return changed


def apply(kind):
    """Descarga e instala. Devuelve las lineas de 'que cambio', o None si no pudo."""
    print("[2/3] Descargando...", flush=True)
    if kind == "zip":
        return _apply_zip()
    if _git("status", "--porcelain", "--untracked-files=no"):
        print("[i] Tenes cambios locales: actualiza a mano con 'git pull'.")
        return None
    old = _git("rev-parse", "HEAD")
    # Sin capturar la salida, para que se vea el progreso de git
    subprocess.run(["git", "-C", str(ROOT), "fetch", "--progress", "origin", BRANCH],
                   check=True, timeout=120,
                   env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    print("[3/3] Instalando...")
    _git("merge", "--ff-only", "--quiet", "FETCH_HEAD")
    commits = _git("log", "--format=- %s", f"{old}..HEAD").splitlines()
    return commits + ["", _git("diff", "--stat", old, "HEAD")]


def notes():
    """La seccion mas nueva de CHANGELOG.md."""
    try:
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    except OSError:
        return "Esta actualizacion no trae notas."
    sections = text.split("\n## ")
    return "## " + sections[1].strip() if len(sections) > 1 else text.strip()


def run(mode, ask=input, restart=True, interactive=None):
    """Busca e instala segun el modo (auto | preguntar | no)."""
    if mode == "no":
        return
    if interactive is None:
        interactive = sys.stdin.isatty()
    try:
        print("[1/3] Buscando actualizaciones...", flush=True)
        kind = check()
        if not kind:
            print("[OK] Ya tenes la ultima version.")
            return
        print("\n[!] HAY UNA ACTUALIZACION DISPONIBLE")
        if mode == "preguntar" and ask("¿Instalar? (s/n): ").strip().lower() != "s":
            return
        before = version()
        changes = apply(kind)
        if changes is None:
            return
    except Exception as e:  # sin internet o sin git: se sigue con la version actual
        print(f"[i] No se pudo actualizar ({type(e).__name__}).")
        return
    print(f"\n[OK] Actualizado: {before} -> {version()}")
    print("\nQue cambio:")
    print("\n".join(changes))
    print("\n[i] Si hay dependencias nuevas: pip install -r requirements.txt")
    if interactive:
        while ask("\nEnter = continuar | l = leer sobre la actualizacion: ").strip().lower() == "l":
            print("\n" + notes())
    if restart:
        sys.stdout.flush()
        os.execv(sys.executable, [sys.executable, str(ROOT / "main.py"), *sys.argv[1:]])
