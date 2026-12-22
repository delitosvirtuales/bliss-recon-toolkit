![Bliss Recon Toolkit](banner.png)

![Bliss Recon Toolkit](banner.png)

# 🛡️ Bliss Recon Toolkit

Reconocimiento y **auditoría defensiva** desde la consola. No solo muestra datos: te dice qué cambió y cómo arreglarlo.

> ⚠️ Usalo únicamente en sistemas propios o con autorización explícita.

## 🚀 Instalación

```bash
git clone https://github.com/delitosvirtuales/bliss-recon-toolkit.git
cd bliss-recon-toolkit
pip install -r requirements.txt
python main.py
```

Requiere Python 3.9 o superior. Funciona en Linux y Termux.

## ✨ Lo que lo diferencia

| Comando | Qué responde |
|---|---|
| `changes` | ¿Qué cambió en mi dominio desde la última revisión? |
| `fix` | ¿Qué líneas de Nginx/Apache agrego para los headers que faltan? |
| `spoof` | ¿Pueden mandar mails falsos con mi dominio? |
| `thirdparty` | ¿Qué terceros se enteran de cada visita? |
| `lookalike` | ¿Hay dominios activos que imitan al mío? |
| `securitytxt` | ¿Hay un contacto para reportar fallas? |

Además: geolocalización, WHOIS, DNS, ASN, puertos, SSL, traceroute, headers, CORS, cookies, WAF, tecnologías, robots/sitemap, endpoints JS, subdominios, directorios, Wayback, CVEs, hashes y Shodan InternetDB.

## ⌨️ Uso por comandos

```bash
python main.py --help
python main.py secheaders ejemplo.com
python main.py report ejemplo.com --formato pdf
python main.py report ejemplo.com --discord
python main.py config formato_reporte pdf
python main.py update
```

El reporte completo (`report`) no incluye escaneo de puertos ni búsqueda por fuerza bruta.

## 🔔 Discord

En el menú, `a` → `discord_webhook` y pegá **tu** webhook. Después elegí `discord_envio`: `nunca`, `preguntar` o `siempre`. Se envían reportes MD o PDF.

El webhook está vacío por defecto y se guarda en `~/.bliss-toolkit/settings.json`, fuera del repositorio. No lo compartas.

## ⚙️ Ajustes

| Ajuste | Valores |
|---|---|
| `formato_reporte` | `md`, `pdf`, `json` |
| `carpeta_reportes` | cualquier carpeta |
| `actualizaciones` | `auto`, `preguntar`, `no` |
| `limite_busqueda` | 1 a 5000 (subdominios y directorios) |
| `colores` | `si`, `no` (también respeta `NO_COLOR`) |
| `modo_simple` | `si` quita adornos, útil con lectores de pantalla |

## 🔄 Actualizaciones

Al abrir el menú se busca una versión nueva en este repositorio y, en modo `auto`, se instala. Con git solo avanza si no tenés cambios locales; los forks no se tocan. Si lo bajaste como ZIP, compara el archivo `VERSION`.

Actualizar implica ejecutar el código nuevo del repositorio. Si preferís revisarlo antes, usá `actualizaciones = no`.

## 🧪 Tests

```bash
python -m unittest discover tests
```

## 🔒 Privacidad

Varias funciones consultan servicios externos (ip-api, ipify, Shodan InternetDB, NVD, Wayback, GitHub), que reciben el objetivo consultado. ip-api se usa por HTTP, sin cifrar.

## 📄 Licencia

MIT. El autor no se responsabiliza por el uso indebido.
