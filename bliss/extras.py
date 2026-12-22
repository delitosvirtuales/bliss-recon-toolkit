"""Herramientas propias: enfocadas en defensa y en entender que hacer con los resultados."""
import hashlib
import json
import re
import socket
import ssl
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests

from . import config
from .common import _host, _linea, _normalize_url

try:
    import dns.resolver
except ImportError:
    dns = None

FIXES = {
    "Strict-Transport-Security": ("max-age=31536000", "Obliga a usar HTTPS."),
    "Content-Security-Policy": ("default-src 'self'", "Limita de donde se cargan scripts. Puede romper tu sitio: probalo primero como Content-Security-Policy-Report-Only."),
    "X-Frame-Options": ("DENY", "Evita que metan tu sitio en un iframe."),
    "X-Content-Type-Options": ("nosniff", "Evita que el navegador adivine tipos de archivo."),
    "Referrer-Policy": ("strict-origin-when-cross-origin", "Filtra menos datos al salir de tu sitio."),
    "Permissions-Policy": ("camera=(), microphone=(), geolocation=()", "Desactiva permisos que no usas."),
}


def fix_generator(target):
    """Genera la configuracion para agregar los headers que faltan."""
    url = _normalize_url(target)
    r = requests.get(url, timeout=10)
    _linea(f"Arreglos para {r.url}")
    missing = [h for h in FIXES if h not in r.headers]
    if not missing:
        print("[OK] No falta ninguno de los headers principales.")
        return
    for h in missing:
        print(f"- {h}: {FIXES[h][1]}")
    print("\n# Nginx (dentro de server {})")
    for h in missing:
        print(f'add_header {h} "{FIXES[h][0]}" always;')
    print("\n# Apache (.htaccess, requiere mod_headers)")
    for h in missing:
        print(f'Header always set {h} "{FIXES[h][0]}"')


def _txt(name):
    try:
        return [b"".join(r.strings).decode(errors="replace")
                for r in dns.resolver.resolve(name, "TXT")]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []


def email_spoofing(domain):
    """¿Pueden mandar mails falsos en nombre del dominio? Revisa SPF y DMARC."""
    domain = _host(domain)
    if dns is None:
        print("[!] Falta dnspython: pip install dnspython")
        return
    spf = [t for t in _txt(domain) if t.lower().startswith("v=spf1")]
    dmarc = [t for t in _txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    _linea(f"Proteccion contra mails falsos: {domain}")
    print(f"SPF:   {spf[0] if spf else '[!] FALTA'}")
    print(f"DMARC: {dmarc[0] if dmarc else '[!] FALTA'}")
    policy = re.search(r";\s*p\s*=\s*(\w+)", dmarc[0]) if dmarc else None
    policy = policy.group(1).lower() if policy else None
    if policy in ("reject", "quarantine"):
        print(f"[OK] DMARC pide '{policy}' para los mails que fallan.")
    else:
        print("[!] RIESGO: DMARC no bloquea mails falsos. Publica p=quarantine o p=reject.")
    if not dmarc:
        print("[i] Si es un subdominio, puede heredar el DMARC del dominio principal.")


class _Resources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.items = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        url = a.get("href") if tag == "link" else a.get("src")
        if tag == "link" and a.get("rel") in ("canonical", "alternate"):
            return
        if tag in ("script", "img", "iframe", "link") and url:
            self.items.append((tag, url, "integrity" in a))


def _third_parties(response):
    parser = _Resources()
    parser.feed(response.text)
    own = (urlparse(response.url).hostname or "").removeprefix("www.")
    found = []
    for tag, src, integrity in parser.items:
        host = urlparse(urljoin(response.url, src)).hostname
        if host and host != own and not host.endswith("." + own):
            found.append((host, tag, integrity))
    return found


def third_parties(target):
    """A quien le avisa la pagina que la visitaste, y que scripts externos confia."""
    r = requests.get(_normalize_url(target), timeout=10)
    found = _third_parties(r)
    _linea(f"Terceros en {r.url}")
    if not found:
        print("[OK] No hay recursos externos en el HTML.")
        return
    for host in sorted({f[0] for f in found}):
        kinds = sorted({t for h, t, _ in found if h == host})
        print(f"- {host} ({', '.join(kinds)})")
    unsafe = sorted({h for h, t, i in found if t == "script" and not i})
    if unsafe:
        print(f"[!] Scripts externos sin 'integrity': {', '.join(unsafe)}")
    print("[i] Solo mira el HTML inicial, no lo que carga JavaScript despues.")


def _variants(domain):
    name, _, tld = domain.partition(".")
    out = set()
    for i in range(len(name)):
        out.add(name[:i] + name[i + 1:])                      # letra faltante
        out.add(name[:i] + name[i] + name[i:])                # letra doble
        if i < len(name) - 1:
            out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])  # invertidas
    for a, b in (("o", "0"), ("l", "1"), ("i", "l"), ("e", "3"), ("m", "rn")):
        if a in name:
            out.add(name.replace(a, b, 1))
    result = {f"{v}.{tld}" for v in out if v and v != name
              and not v.startswith("-") and not v.endswith("-")}
    result |= {f"{name}.{t}" for t in ("com", "net", "org", "co", "info") if t != tld}
    return sorted(result)


def lookalikes(domain):
    """Dominios parecidos al tuyo que ya estan activos (posible phishing)."""
    domain = _host(domain).removeprefix("www.")
    if "." not in domain:
        print("[!] Escribi un dominio completo, ej: ejemplo.com")
        return
    candidates = _variants(domain)
    _linea(f"Dominios parecidos a {domain} ({len(candidates)} variantes)")
    count = 0
    for name in candidates:
        try:
            ip = socket.gethostbyname(name)
        except (OSError, UnicodeError):
            continue
        count += 1
        print(f"- {name} -> {ip}")
    print(f"\n{count} activos. Que exista no significa que sea malicioso: revisalo.")


def _snapshot(domain):
    r = requests.get(f"https://{domain}", timeout=10)
    snap = {
        "IP": sorted({i[4][0] for i in socket.getaddrinfo(domain, 443, socket.AF_INET)}),
        "Status": r.status_code,
        "URL final": r.url,
        "Server": r.headers.get("Server", ""),
        "Headers de seguridad": sorted(h for h in FIXES if h in r.headers),
        "Terceros": sorted({f[0] for f in _third_parties(r)}),
    }
    with socket.create_connection((domain, 443), timeout=8) as sock:
        with ssl.create_default_context().wrap_socket(sock, server_hostname=domain) as s:
            snap["Certificado (SHA256)"] = hashlib.sha256(s.getpeercert(True)).hexdigest()
    if dns is not None:
        for kind in ("MX", "NS", "TXT"):
            try:
                snap[kind] = sorted(x.to_text() for x in dns.resolver.resolve(domain, kind))
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                snap[kind] = []
    return snap


def changes(domain):
    """Compara el dominio con la ultima vez que lo revisaste."""
    domain = _host(domain).lower()
    new = _snapshot(domain)
    folder = config.HOME_DIR / "historial"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (re.sub(r"[^a-z0-9.-]", "_", domain) + ".json")
    _linea(f"Cambios en {domain}")
    try:
        old = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        old = None
    if old is None:
        print("Primera revision: guarde una foto. Volve a correrlo mas adelante.")
    else:
        diff = [k for k in new if old.get(k) != new[k]]
        for k in diff:
            print(f"[!] {k}\n    antes: {old.get(k)}\n    ahora: {new[k]}")
        if not diff:
            print("[OK] Sin cambios desde la ultima revision.")
    path.write_text(json.dumps(new, indent=2), encoding="utf-8")


def security_txt(target):
    """¿El sitio dice donde reportar fallas de seguridad?"""
    host = _host(target)
    r = requests.get(f"https://{host}/.well-known/security.txt", timeout=10)
    _linea(f"security.txt de {host}")
    if r.status_code == 200 and re.search(r"(?im)^contact:", r.text):
        print(r.text[:2000])
    else:
        print("[!] No publica security.txt (ver https://securitytxt.org).")
