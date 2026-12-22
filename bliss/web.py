"""Auditoria y reconocimiento web."""
import re
import socket
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin

import requests

from .common import _host, _linea, _normalize_url, fetch_wordlist

SUBDOMAINS_WORDLIST_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt"


DIRS_WORDLIST_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt"


SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-XSS-Protection",
]


RISKY_HTTP_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}


WAF_SIGNATURES = {
    "cf-ray": "Cloudflare",
    "__cfduid": "Cloudflare",
    "x-sucuri-id": "Sucuri",
    "sucuri-cloudproxy": "Sucuri",
    "x-akamai": "Akamai",
    "akamaighost": "Akamai",
    "incap_ses": "Incapsula",
    "visid_incap": "Incapsula",
    "x-iinfo": "Incapsula",
    "barracuda": "Barracuda",
    "x-waf-event-info": "AWS WAF",
    "awselb": "AWS ELB/WAF",
    "x-cdn": "Generico CDN/WAF",
    "server: bigip": "F5 BIG-IP ASM",
}


def http_headers(target):
    url = _normalize_url(target)
    try:
        r = requests.get(url, timeout=10, allow_redirects=True)
    except requests.RequestException as e:
        print(f"[!] Error consultando {url}: {e}")
        return

    _linea(f"HTTP headers de {url}")
    print(f"Status: {r.status_code}")
    print(f"URL final: {r.url}")
    for header, valor in r.headers.items():
        print(f"{header}: {valor}")


def http_methods(target):
    """Chequea que metodos HTTP acepta el servidor (OPTIONS) y marca los riesgosos."""
    url = _normalize_url(target)
    try:
        r = requests.options(url, timeout=8)
    except requests.RequestException as e:
        print(f"[!] Error consultando {url}: {e}")
        return

    allow = r.headers.get("Allow", "")
    metodos = [m.strip().upper() for m in allow.split(",") if m.strip()]

    _linea(f"Metodos HTTP permitidos en {url}")
    if not metodos:
        print("[!] El servidor no devolvio header 'Allow' (puede que OPTIONS este bloqueado).")
        return

    for m in metodos:
        flag = " [!] RIESGOSO" if m in RISKY_HTTP_METHODS else ""
        print(f"{m}{flag}")


def security_headers(target):
    """Audita los headers de seguridad presentes/ausentes, estilo securityheaders.com."""
    url = _normalize_url(target)
    try:
        r = requests.get(url, timeout=10)
    except requests.RequestException as e:
        print(f"[!] Error consultando {url}: {e}")
        return

    _linea(f"Auditoria de security headers de {url}")
    presentes = 0
    for h in SECURITY_HEADERS:
        if h in r.headers:
            print(f"[OK]   {h}: {r.headers[h]}")
            presentes += 1
        else:
            print(f"[FALTA] {h}")

    score = round((presentes / len(SECURITY_HEADERS)) * 100)
    print(f"\nScore: {presentes}/{len(SECURITY_HEADERS)} headers presentes ({score}%)")


def cors_check(target):
    """Testea si el servidor refleja cualquier Origin (misconfiguracion clasica de CORS)."""
    url = _normalize_url(target)
    origen_test = "https://evil-test-domain.com"
    try:
        r = requests.get(url, headers={"Origin": origen_test}, timeout=10)
    except requests.RequestException as e:
        print(f"[!] Error consultando {url}: {e}")
        return

    acao = r.headers.get("Access-Control-Allow-Origin")
    acac = r.headers.get("Access-Control-Allow-Credentials")

    _linea(f"CORS check de {url}")
    print(f"Origin enviado:                {origen_test}")
    print(f"Access-Control-Allow-Origin:   {acao or '(ausente)'}")
    print(f"Access-Control-Allow-Credentials: {acac or '(ausente)'}")

    if acao == origen_test:
        print("[!] VULNERABLE: el servidor refleja cualquier Origin arbitrario.")
        if acac == "true":
            print("[!] CRITICO: ademas permite credenciales (cookies/auth) con ese origin.")
    elif acao == "*":
        print("[i] CORS abierto a cualquier origen (*), revisar si expone datos sensibles.")
    else:
        print("[OK] No parece reflejar origenes arbitrarios.")


def cookie_audit(target):
    """Audita las flags de seguridad de las cookies que setea el servidor."""
    url = _normalize_url(target)
    try:
        r = requests.get(url, timeout=10)
    except requests.RequestException as e:
        print(f"[!] Error consultando {url}: {e}")
        return

    _linea(f"Auditoria de cookies de {url}")
    # Incluye las cookies seteadas durante redirecciones
    cookies_raw = []
    for resp in [*r.history, r]:
        cookies_raw += resp.raw.headers.getlist("Set-Cookie")

    if not cookies_raw:
        print("El servidor no seteo cookies en esta respuesta.")
        return

    for c in cookies_raw:
        nombre = c.split("=")[0]
        print(f"\nCookie: {nombre}")
        atributos = {p.split("=")[0].strip().lower() for p in c.split(";")[1:]}
        for flag in ("Secure", "HttpOnly", "SameSite"):
            estado = "OK" if flag.lower() in atributos else "[!] FALTA"
            print(f"  {flag}: {estado}")


def waf_detect(target):
    """Deteccion pasiva de WAF/CDN por firmas conocidas en headers y cookies."""
    url = _normalize_url(target)
    try:
        r = requests.get(url, timeout=10)
    except requests.RequestException as e:
        print(f"[!] Error consultando {url}: {e}")
        return

    _linea(f"Deteccion de WAF en {url}")
    lineas = [f"{k}: {v}" for k, v in r.headers.items()]
    lineas += [f"{k}={v}" for k, v in r.cookies.get_dict().items()]
    blob = "\n".join(lineas).lower()
    detectados = set()

    for firma, nombre in WAF_SIGNATURES.items():
        if firma in blob:
            detectados.add(nombre)

    if detectados:
        print(f"[!] Posible WAF/CDN detectado: {', '.join(sorted(detectados))}")
    else:
        print("No se detecto firma de WAF conocida (no significa que no haya uno).")


def tech_fingerprint(target):
    """Detecta tecnologia (server, CMS, frameworks) por headers y HTML."""
    url = _normalize_url(target)
    try:
        r = requests.get(url, timeout=10)
    except requests.RequestException as e:
        print(f"[!] Error consultando {url}: {e}")
        return

    _linea(f"Fingerprint tecnologico de {url}")

    server = r.headers.get("Server")
    powered = r.headers.get("X-Powered-By")
    if server:
        print(f"Server:        {server}")
    if powered:
        print(f"X-Powered-By:  {powered}")

    html = r.text.lower()
    detecciones = []

    firmas = {
        "wordpress": "wp-content",
        "joomla": "joomla",
        "drupal": "drupal",
        "shopify": "cdn.shopify.com",
        "wix": "wix.com",
        "react": "react-dom",
        "next.js": "__next",
        "vue.js": "__vue__",
        "angular": "ng-version",
        "laravel": "laravel_session",
        "django": "csrfmiddlewaretoken",
        "cloudflare": "cloudflare",
    }
    for nombre, firma in firmas.items():
        if firma in html or firma in str(r.headers).lower():
            detecciones.append(nombre)

    generator = re.search(r'<meta name="generator" content="([^"]+)"', r.text, re.IGNORECASE)
    if generator:
        print(f"Generator tag: {generator.group(1)}")

    if detecciones:
        print(f"Tecnologias detectadas: {', '.join(sorted(set(detecciones)))}")
    else:
        print("No se detectaron firmas de tecnologia conocidas.")


def robots_sitemap(target):
    """Revisa robots.txt y sitemap.xml en busca de rutas interesantes."""
    base = _normalize_url(target).rstrip("/")

    _linea(f"robots.txt de {base}")
    try:
        r = requests.get(f"{base}/robots.txt", timeout=8)
        if r.status_code == 200 and r.text.strip():
            print(r.text[:2000])
        else:
            print(f"[!] No hay robots.txt accesible (status {r.status_code})")
    except requests.RequestException as e:
        print(f"[!] Error: {e}")

    _linea(f"sitemap.xml de {base}")
    try:
        r = requests.get(f"{base}/sitemap.xml", timeout=8)
        if r.status_code == 200 and r.text.strip():
            print(r.text[:2000])
        else:
            print(f"[!] No hay sitemap.xml accesible (status {r.status_code})")
    except requests.RequestException as e:
        print(f"[!] Error: {e}")


def wayback_urls(domain, limit=100):
    """Trae URLs historicas indexadas por Wayback Machine para el dominio."""
    domain = _host(domain)
    _linea(f"Wayback Machine URLs de {domain}")
    try:
        r = requests.get(
            "http://web.archive.org/cdx/search/cdx",
            params={
                "url": f"{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": limit,
            },
            timeout=20,
        )
        r.raise_for_status()
        data = r.json()
    except requests.RequestException as e:
        print(f"[!] Error consultando Wayback: {e}")
        return
    except ValueError:
        print("[!] Respuesta invalida de Wayback Machine.")
        return

    if len(data) <= 1:
        print("No se encontraron URLs archivadas para este dominio.")
        return

    urls = [fila[0] for fila in data[1:]]
    print(f"{len(urls)} URLs encontradas:\n")
    for u in urls:
        print(u)


def js_endpoint_scraper(target, max_js=5):
    """Extrae archivos .js de una pagina y busca rutas/endpoints dentro de ellos."""
    url = _normalize_url(target)
    try:
        r = requests.get(url, timeout=10)
    except requests.RequestException as e:
        print(f"[!] Error consultando {url}: {e}")
        return

    scripts = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', r.text, re.IGNORECASE)
    if not scripts:
        print("No se encontraron archivos .js enlazados en la pagina.")
        return

    scripts = scripts[:max_js]
    _linea(f"JS endpoint scraper de {url} ({len(scripts)} archivos)")

    endpoint_pattern = re.compile(r'''["'](/[a-zA-Z0-9_\-/]{2,60}(?:\.[a-zA-Z]{2,5})?)["']''')
    encontrados = set()

    for src in scripts:
        js_url = urljoin(url, src)
        try:
            jr = requests.get(js_url, timeout=10)
        except requests.RequestException:
            continue
        print(f"\n[{js_url}]")
        matches = endpoint_pattern.findall(jr.text)
        rutas_utiles = sorted(set(
            m for m in matches
            if not m.endswith((".png", ".jpg", ".jpeg", ".svg", ".css", ".woff", ".woff2"))
        ))[:30]
        for ruta in rutas_utiles:
            print(f"  {ruta}")
            encontrados.add(ruta)

    print(f"\n--- Total de rutas unicas encontradas: {len(encontrados)} ---")


def _try_resolve(sub, domain):
    fqdn = f"{sub}.{domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return (fqdn, ip)
    except socket.gaierror:
        return None


def fuzz_subdomains(domain, limit=300, workers=30):
    domain = _host(domain)
    print("\n[+] Descargando wordlist de subdominios desde GitHub...")
    words = fetch_wordlist(SUBDOMAINS_WORDLIST_URL, limit=limit)
    if not words:
        return

    print(f"[+] {len(words)} palabras cargadas. Fuzzeando {domain} (workers={workers})...\n")
    encontrados = []

    # Si un nombre al azar resuelve, hay wildcard DNS: se descartan esas IPs
    wildcard_ips = set()
    for _ in range(3):
        prueba = _try_resolve(uuid.uuid4().hex, domain)
        if prueba:
            wildcard_ips.add(prueba[1])
    if wildcard_ips:
        print(f"[i] Wildcard DNS detectado ({', '.join(wildcard_ips)}), filtrando.")

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_try_resolve, w, domain): w for w in words}
        for future in as_completed(futures):
            result = future.result()
            if result and result[1] not in wildcard_ips:
                fqdn, ip = result
                print(f"[+] {fqdn} -> {ip}")
                encontrados.append((fqdn, ip))

    print(f"\n--- Fuzz terminado: {len(encontrados)} subdominios encontrados de {len(words)} probados ---")


def _try_path(base_url, path, timeout=6):
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=False)
        if r.status_code != 404:
            return (url, r.status_code, len(r.content), r.headers.get("Location", ""))
    except requests.RequestException:
        return None
    return None


def fuzz_directories(target, limit=300, workers=20):
    base_url = _normalize_url(target)

    print("\n[+] Descargando wordlist de directorios desde GitHub...")
    words = fetch_wordlist(DIRS_WORDLIST_URL, limit=limit)
    if not words:
        return

    print(f"[+] {len(words)} rutas cargadas. Fuzzeando {base_url} (workers={workers})...\n")
    encontrados = []

    # Huella de una ruta inexistente, para descartar "soft 404"
    falsa = uuid.uuid4().hex
    base_404 = _try_path(base_url, falsa)
    if base_404:
        print(f"[i] Las rutas inexistentes responden {base_404[1]}, filtrando parecidas.")

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_try_path, base_url, w): w for w in words}
        for future in as_completed(futures):
            result = future.result()
            if result:
                url, status, largo, destino = result
                if base_404 and status == base_404[1]:
                    ruta = url[len(base_url.rstrip("/")) + 1:]
                    if status in (301, 302, 303, 307, 308):
                        # El destino suele repetir la ruta pedida
                        if destino.replace(ruta, falsa) == base_404[3]:
                            continue
                    elif abs(largo - base_404[2]) <= 50:
                        continue
                print(f"[+] {status} -> {url}")
                encontrados.append((url, status))

    print(f"\n--- Fuzz terminado: {len(encontrados)} rutas encontradas de {len(words)} probadas ---")
