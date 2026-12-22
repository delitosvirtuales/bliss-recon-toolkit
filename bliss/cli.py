"""Menu interactivo y modo por comandos."""
import argparse
import sys
from collections import namedtuple

from . import config, discord, extras, intel, network, report, ui, updater, web

Tool = namedtuple("Tool", "name category title prompt func help")


def _ip_geo(ip):
    ip = ip or network.my_ip()
    if ip:
        network.ip_geo(ip)


def _my_ip(_):
    network.my_ip()


def _subs(domain):
    web.fuzz_subdomains(domain, limit=config.load()["limite_busqueda"])


def _dirs(url):
    web.fuzz_directories(url, limit=config.load()["limite_busqueda"])


N, W, I, B = "Red y dominios", "Sitio web", "Inteligencia", "Bliss: defensa"
DOM, URL, IP = "Dominio (ej: ejemplo.com)", "Dominio o URL", "IP"
TOOLS = [
    Tool("geo", N, "Geolocalizar IP", "IP (vacio = la tuya)", _ip_geo, "Pais y proveedor aproximados."),
    Tool("whois", N, "WHOIS", DOM, network.domain_whois, "Registro del dominio y vencimiento."),
    Tool("dns", N, "Dominio a IP", DOM, network.dns_lookup, "Resuelve un dominio."),
    Tool("records", N, "Registros DNS", DOM, network.dns_records, "A, AAAA, MX, NS, TXT, CNAME y SOA."),
    Tool("myip", N, "Mi IP publica", None, _my_ip, "La IP con la que salis a internet."),
    Tool("rdns", N, "DNS inverso", IP, network.reverse_dns, "Nombre asociado a una IP."),
    Tool("asn", N, "ASN y organizacion", IP, network.asn_lookup, "A que red pertenece una IP."),
    Tool("ports", N, "Escaneo de puertos comunes", "Host o IP", network.port_scan, "Activo: toca el servidor."),
    Tool("ssl", N, "Certificado SSL", DOM, network.ssl_info, "Emisor y vencimiento."),
    Tool("trace", N, "Traceroute", "Host o IP", network.traceroute, "Saltos hasta el destino."),
    Tool("headers", W, "Headers HTTP", URL, web.http_headers, "Respuesta del servidor."),
    Tool("secheaders", W, "Headers de seguridad", URL, web.security_headers, "Cuales estan y cuales faltan."),
    Tool("methods", W, "Metodos HTTP", URL, web.http_methods, "Metodos que anuncia el servidor."),
    Tool("cors", W, "CORS", URL, web.cors_check, "Si confia en cualquier origen."),
    Tool("cookies", W, "Cookies", URL, web.cookie_audit, "Flags Secure, HttpOnly y SameSite."),
    Tool("waf", W, "WAF / CDN", URL, web.waf_detect, "Firmas de firewalls conocidos."),
    Tool("tech", W, "Tecnologias", URL, web.tech_fingerprint, "CMS y frameworks probables."),
    Tool("robots", W, "robots.txt y sitemap", URL, web.robots_sitemap, "Rutas publicadas."),
    Tool("js", W, "Rutas en JavaScript", URL, web.js_endpoint_scraper, "Endpoints mencionados en los .js."),
    Tool("subs", W, "Buscar subdominios", DOM, _subs, "Activo: prueba nombres (ver limite en Ajustes)."),
    Tool("dirs", W, "Buscar directorios", URL, _dirs, "Activo: prueba rutas (ver limite en Ajustes)."),
    Tool("wayback", I, "URLs historicas", DOM, web.wayback_urls, "Lo archivado en Wayback Machine."),
    Tool("cve", I, "Buscar CVEs", "Producto (ej: apache 2.4)", intel.cve_lookup, "Base de vulnerabilidades NVD."),
    Tool("hash", I, "Identificar hash", "Hash", intel.hash_identify, "Tipo probable. No crackea."),
    Tool("shodan", I, "Shodan InternetDB", IP, network.shodan_internetdb, "Datos ya indexados de una IP."),
    Tool("changes", B, "Que cambio desde la ultima vez", DOM, extras.changes, "DNS, certificado, headers y terceros."),
    Tool("fix", B, "Generar arreglos de headers", URL, extras.fix_generator, "Lineas listas para Nginx y Apache."),
    Tool("spoof", B, "¿Pueden falsificar tus mails?", DOM, extras.email_spoofing, "Revisa SPF y DMARC."),
    Tool("thirdparty", B, "Quien se entera de tu visita", URL, extras.third_parties, "Recursos de terceros en la pagina."),
    Tool("lookalike", B, "Dominios que imitan al tuyo", DOM, extras.lookalikes, "Variantes activas, posible phishing."),
    Tool("securitytxt", B, "Contacto de seguridad", DOM, extras.security_txt, "Busca security.txt."),
]
BY_NAME = {t.name: t for t in TOOLS}

# El reporte completo no incluye escaneo de puertos ni fuzzing
FULL = ["whois", "records", "ssl", "secheaders", "cookies", "cors", "tech",
        "spoof", "thirdparty", "securitytxt", "fix"]


def export(target, sections, fmt=None, send=None):
    """Guarda el reporte y lo envia a Discord segun los ajustes."""
    cfg = config.load()
    try:
        path = report.save(target, sections, fmt or cfg["formato_reporte"], cfg["carpeta_reportes"])
    except OSError as e:
        print(f"[!] No se pudo guardar el reporte: {e}")
        print("[i] Solucion: en Termux ejecuta termux-setup-storage, o cambia carpeta_reportes en Ajustes.")
        return
    print(f"[OK] Reporte guardado en {path}")
    if "com.termux" in str(path):
        print(f"[i] Para abrirlo: termux-open '{path}'")
        if "/storage/" not in str(path):
            print("[i] Para verlo en Descargas: python main.py config carpeta_reportes ~/storage/downloads")
    if send is None:
        send = cfg["discord_envio"] == "siempre"
        if cfg["discord_envio"] == "preguntar" and cfg["discord_webhook"] and sys.stdin.isatty():
            send = input("¿Enviar a tu Discord? (s/n): ").strip().lower() == "s"
    if send:
        if path.suffix == ".json":
            print("[i] A Discord solo se envian MD o PDF.")
        else:
            discord.send(cfg["discord_webhook"], path, target)


def run_tools(names, value):
    return [(BY_NAME[n].title, report.run_captured(BY_NAME[n].func, value)) for n in names]


def settings_menu():
    keys = list(config.DEFAULTS)
    while True:
        cfg = config.load()
        ui.setup(cfg)
        print("\nAJUSTES")
        for i, k in enumerate(keys, 1):
            options = f"  [{'/'.join(config.CHOICES[k])}]" if k in config.CHOICES else ""
            print(f" {i}) {k.replace('_', ' ')}: {config.shown(k, cfg[k])}{options}")
        choice = input("\nNumero para cambiar (enter = volver): ").strip()
        if not choice:
            return
        if not (choice.isdecimal() and 1 <= int(choice) <= len(keys)):
            print("[!] Opcion invalida.")
            continue
        key = keys[int(choice) - 1]
        if key == "discord_webhook":
            import getpass
            value = getpass.getpass("Pega el webhook (no se muestra; vacio = borrar): ")
        else:
            value = input("Nuevo valor: ")
        try:
            config.set_value(key, value)
            print("[OK] Guardado.")
        except (ValueError, OSError) as e:
            print(f"[!] {e}")


def interactive():
    ui.setup(config.load())
    updater.run(config.load()["actualizaciones"])
    while True:
        cfg = config.load()
        ui.setup(cfg)
        ui.header(cfg, updater.version())
        ui.menu(TOOLS, cfg["modo_simple"])
        op = input("\n" + ui.paint("bliss ❯ ", 51, True)).strip().lower()
        if op == "0":
            print("Chau.")
            return
        if op == "a":
            settings_menu()
            continue
        if op == "u":
            updater.run("preguntar")
            print(f"Version actual: {updater.version()}")
        elif op == "r":
            target = input("Dominio para el reporte: ").strip()
            if target:
                export(target, run_tools(FULL, target))
        elif op.startswith("?") and op[1:].isdecimal() and 1 <= int(op[1:]) <= len(TOOLS):
            print(TOOLS[int(op[1:]) - 1].help)
        elif op.isdecimal() and 1 <= int(op) <= len(TOOLS):
            tool = TOOLS[int(op) - 1]
            value = input(f"{tool.prompt}: ").strip() if tool.prompt else ""
            if not value and tool.prompt and tool.name != "geo":
                continue
            sections = run_tools([tool.name], value)
            if input("\n¿Guardar reporte? (s/N): ").strip().lower() == "s":
                export(value or tool.name, sections)
        else:
            found = [(i, t) for i, t in enumerate(TOOLS, 1)
                     if op and op in f"{t.name} {t.title} {t.help}".lower()]
            for i, t in found:
                print(f" {i:>2}) {t.title}: {t.help}")
            if not found:
                print("[!] No encontre esa opcion.")
        input("\n(enter para continuar) ")


def build_parser():
    p = argparse.ArgumentParser(
        prog="python main.py", description="Bliss Recon Toolkit. Sin argumentos abre el menu.",
        epilog="Ejemplos:\n  python main.py secheaders ejemplo.com\n"
               "  python main.py report ejemplo.com --formato pdf --discord\n\n"
               "Herramientas:\n" + "\n".join(f"  {t.name:<12} {t.title}" for t in TOOLS),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("comando", choices=[*BY_NAME, "report", "config", "update"], metavar="comando")
    p.add_argument("valor", nargs="*", help="objetivo, o para config: clave valor")
    p.add_argument("--formato", choices=config.CHOICES["formato_reporte"], help="guarda un reporte")
    p.add_argument("--discord", action="store_true", help="envia el reporte a tu webhook")
    return p


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if not argv:
            interactive()
            return 0
        parser = build_parser()
        args = parser.parse_args(argv)
        ui.setup(config.load())
        if args.comando == "update":
            updater.run("auto", restart=False)
            print(f"Version actual: {updater.version()}")
        elif args.comando == "config":
            if not args.valor:
                for k, v in config.load().items():
                    print(f"{k} = {config.shown(k, v)}")
            elif len(args.valor) == 2:
                try:
                    config.set_value(*args.valor)
                    print("[OK] Guardado.")
                except ValueError as e:
                    parser.error(str(e))
            else:
                parser.error("uso: config clave valor")
        else:
            tool = BY_NAME.get(args.comando)
            value = " ".join(args.valor)
            if not value and (not tool or (tool.prompt and tool.name != "geo")):
                parser.error("falta el objetivo")
            sections = run_tools([args.comando] if tool else FULL, value)
            if not tool or args.formato or args.discord:
                export(value or args.comando, sections, args.formato,
                       send=True if args.discord else None)
    except (KeyboardInterrupt, EOFError):
        print("\nCortado.")
        return 130
    return 0
