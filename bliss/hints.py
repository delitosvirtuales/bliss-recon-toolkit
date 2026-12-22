"""Soluciones sugeridas para los errores mas comunes."""
import re

HINTS = [
    (r"NoResolverConfiguration|resolv\.conf", "actualiza el toolkit (opcion u); usa DNS publicos en Termux."),
    (r"Falta la libreria|Falta dnspython|ModuleNotFoundError", "ejecuta: pip install -r requirements.txt"),
    (r"CERTIFICATE_VERIFY_FAILED|SSLError|SSLCertVerification", "revisa la fecha del telefono; si esta bien, el certificado del sitio tiene un problema."),
    (r"NameResolutionError|Failed to resolve|getaddrinfo|gaierror|No address associated|Name or service not known|No se pudo resolver", "revisa que el dominio este bien escrito y que tengas internet."),
    (r"Timeout|timed out|tardo demasiado", "el servidor no responde a tiempo: proba de nuevo o cambia de red."),
    (r"ConnectionRefused|Connection refused", "el servidor no acepta conexiones en ese puerto."),
    (r"NVD.*(?:403|429)|(?:403|429).*nvd", "NVD limita las consultas: espera 30 segundos."),
    (r"ConnectionError|Max retries|Network is unreachable", "comprueba tu conexion (WiFi o datos) y volve a intentar."),
    (r"PermissionError|Permission denied", "en Termux ejecuta: termux-setup-storage"),
    (r"JSONDecodeError|Respuesta invalida", "el servicio externo fallo: espera unos minutos."),
]


def hints_for(output):
    """Soluciones que aplican a las lineas de error de una salida (maximo 2)."""
    errors = "\n".join(l for l in output.splitlines() if l.lstrip().startswith("[!]"))
    return [tip for pattern, tip in HINTS if re.search(pattern, errors, re.IGNORECASE)][:2]
