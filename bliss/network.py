"""IP, DNS, WHOIS, puertos, SSL y traceroute."""
import datetime
import shutil
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

from .common import _host, _linea

try:
    import whois
except ImportError:
    whois = None

try:
    import dns.resolver
except ImportError:
    dns = None

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443,
                445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443]


def ip_geo(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=8)
        data = r.json()
    except requests.RequestException as e:
        print(f"[!] Error de conexion: {e}")
        return

    if data.get("status") == "fail":
        print(f"[!] No se pudo geolocalizar: {data.get('message')}")
        return

    _linea(f"Geolocalizacion de {ip}")
    print(f"Pais:      {data.get('country')} ({data.get('countryCode')})")
    print(f"Region:    {data.get('regionName')}")
    print(f"Ciudad:    {data.get('city')}")
    print(f"ISP:       {data.get('isp')}")
    print(f"Org:       {data.get('org')}")
    print(f"Lat/Lon:   {data.get('lat')}, {data.get('lon')}")
    print(f"Zona hor.: {data.get('timezone')}")


def my_ip():
    try:
        r = requests.get("https://api.ipify.org?format=json", timeout=8)
        ip = r.json().get("ip")
        print(f"\nTu IP publica es: {ip}")
        return ip
    except requests.RequestException as e:
        print(f"[!] Error de conexion: {e}")
        return None


def asn_lookup(ip):
    """Info de ASN / bloque de red al que pertenece una IP."""
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,message,query,as,asname,isp,org,country"},
            timeout=8,
        )
        data = r.json()
    except requests.RequestException as e:
        print(f"[!] Error de conexion: {e}")
        return

    if data.get("status") == "fail":
        print(f"[!] {data.get('message')}")
        return

    _linea(f"ASN / Org de {ip}")
    print(f"ASN:      {data.get('as')}")
    print(f"AS Name:  {data.get('asname')}")
    print(f"ISP:      {data.get('isp')}")
    print(f"Org:      {data.get('org')}")
    print(f"Pais:     {data.get('country')}")


def domain_whois(domain):
    domain = _host(domain)
    if whois is None:
        print("[!] Falta la libreria python-whois. Instala con:")
        print("    pip install python-whois")
        return

    try:
        data = whois.whois(domain)
    except Exception as e:
        print(f"[!] Error consultando WHOIS: {e}")
        return

    _linea(f"WHOIS de {domain}")
    print(f"Registrar:      {data.registrar}")
    print(f"Creado:         {data.creation_date}")
    print(f"Expira:         {data.expiration_date}")
    print(f"Actualizado:    {data.updated_date}")
    print(f"Name servers:   {data.name_servers}")
    print(f"Estado:         {data.status}")


def dns_lookup(domain):
    domain = _host(domain)
    try:
        ip = socket.gethostbyname(domain)
        _linea(f"DNS lookup de {domain}")
        print(f"IP: {ip}")
    except socket.gaierror as e:
        print(f"[!] No se pudo resolver {domain}: {e}")


def dns_records(domain):
    """Dump completo de registros DNS (A, AAAA, MX, NS, TXT, CNAME)."""
    domain = _host(domain)
    if dns is None:
        print("[!] Falta la libreria dnspython. Instala con:")
        print("    pip install dnspython")
        return

    _linea(f"Registros DNS de {domain}")
    tipos = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    for tipo in tipos:
        try:
            respuestas = dns.resolver.resolve(domain, tipo)
            print(f"\n{tipo}:")
            for r in respuestas:
                print(f"  {r.to_text()}")
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN:
            print(f"[!] El dominio {domain} no existe.")
            return
        except Exception:
            continue


def reverse_dns(ip):
    try:
        host, aliases, _ = socket.gethostbyaddr(ip)
        _linea(f"Reverse DNS de {ip}")
        print(f"Hostname: {host}")
        if aliases:
            print(f"Alias:    {', '.join(aliases)}")
    except socket.herror as e:
        print(f"[!] No se encontro PTR para {ip}: {e}")


def traceroute(target):
    """Traceroute usando el binario del sistema (traceroute/tracert) si esta disponible."""
    target = _host(target)
    binario = shutil.which("traceroute") or shutil.which("tracert")
    if not binario:
        print("[!] No se encontro 'traceroute' instalado.")
        print("    En Termux: pkg install traceroute")
        return

    _linea(f"Traceroute a {target}")
    try:
        proceso = subprocess.run(
            [binario, target], capture_output=True, text=True, timeout=60
        )
        print(proceso.stdout or proceso.stderr)
    except subprocess.TimeoutExpired:
        print("[!] Traceroute tardo demasiado, cortado.")
    except Exception as e:
        print(f"[!] Error ejecutando traceroute: {e}")


def _scan_port(ip, port, timeout=1.5):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        result = s.connect_ex((ip, port))
        if result == 0:
            try:
                banner = s.recv(64).decode(errors="ignore").strip()
            except Exception:
                banner = ""
            return (port, banner)
    return None


def port_scan(target, ports=None, workers=40):
    target = _host(target)
    ports = ports or COMMON_PORTS
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror as e:
        print(f"[!] No se pudo resolver {target}: {e}")
        return

    _linea(f"Port scan de {target} ({ip})")
    print(f"Probando {len(ports)} puertos...\n")
    abiertos = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_scan_port, ip, p): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                port, banner = result
                info = f"[+] Puerto {port} ABIERTO"
                if banner:
                    info += f" | banner: {banner[:40]}"
                print(info)
                abiertos.append(port)

    print(f"\n--- Scan terminado: {len(abiertos)}/{len(ports)} puertos abiertos ---")


def shodan_internetdb(ip):
    """Consulta InternetDB de Shodan (gratis, sin API key): puertos, CPEs y CVEs conocidos."""
    try:
        r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=10)
    except requests.RequestException as e:
        print(f"[!] Error de conexion: {e}")
        return

    if r.status_code == 404:
        print(f"[!] Shodan no tiene datos indexados para {ip}.")
        return
    if r.status_code != 200:
        print(f"[!] Error consultando InternetDB (status {r.status_code}).")
        return

    data = r.json()
    _linea(f"Shodan InternetDB de {ip}")
    print(f"Hostnames: {data.get('hostnames') or '-'}")
    print(f"Puertos:   {data.get('ports') or '-'}")
    print(f"CPEs:      {data.get('cpes') or '-'}")
    vulns = data.get("vulns") or []
    if vulns:
        print(f"[!] CVEs conocidos asociados: {', '.join(vulns)}")
    else:
        print("CVEs conocidos: ninguno indexado")
    print(f"Tags:      {data.get('tags') or '-'}")


def ssl_info(domain, port=443):
    domain = _host(domain)
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
    except OSError as e:
        print(f"[!] Error obteniendo certificado: {e}")
        return

    _linea(f"Certificado SSL de {domain}")
    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    print(f"Emitido a:      {subject.get('commonName')}")
    print(f"Emisor:         {issuer.get('organizationName')} ({issuer.get('commonName')})")
    print(f"Valido desde:   {cert.get('notBefore')}")
    print(f"Valido hasta:   {cert.get('notAfter')}")

    try:
        expira = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        dias = (expira - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)).days
        if dias < 0:
            print("Estado:         [!] CERTIFICADO EXPIRADO")
        elif dias < 15:
            print(f"Estado:         [!] Expira en {dias} dias, ojo")
        else:
            print(f"Estado:         OK ({dias} dias restantes)")
    except Exception:
        pass
