#!/usr/bin/env python3
"""
validar_apikey.py - Comprueba si una API key funciona.

Solo usa la librería estándar de Python 3 (incluida en Fedora).

Uso:
  ./validar_apikey.py                      # pide la clave sin mostrarla
  ./validar_apikey.py -p openai            # fuerza el proveedor
  API_KEY=xxx ./validar_apikey.py          # clave desde variable de entorno
  ./validar_apikey.py --url https://mi.api/v1/me --header "Authorization: Bearer {key}"
  ./validar_apikey.py --list               # lista proveedores soportados

Códigos de salida: 0 = válida, 1 = inválida, 2 = no concluyente / error de red.
"""

import argparse
import getpass
import json
import os
import sys
import urllib.error
import urllib.request

# nombre: (url, cabeceras, prefijos para autodetección)
PROVIDERS = {
    "anthropic": ("https://api.anthropic.com/v1/models",
                  {"x-api-key": "{key}", "anthropic-version": "2023-06-01"},
                  ["sk-ant-"]),
    "openrouter": ("https://openrouter.ai/api/v1/key",
                   {"Authorization": "Bearer {key}"}, ["sk-or-"]),
    "openai": ("https://api.openai.com/v1/models",
               {"Authorization": "Bearer {key}"}, ["sk-proj-", "sk-"]),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/models",
               {"x-goog-api-key": "{key}"}, ["AIza"]),
    "groq": ("https://api.groq.com/openai/v1/models",
             {"Authorization": "Bearer {key}"}, ["gsk_"]),
    "mistral": ("https://api.mistral.ai/v1/models",
                {"Authorization": "Bearer {key}"}, []),
    "deepseek": ("https://api.deepseek.com/models",
                 {"Authorization": "Bearer {key}"}, []),
    "github": ("https://api.github.com/user",
               {"Authorization": "Bearer {key}",
                "Accept": "application/vnd.github+json"},
               ["ghp_", "github_pat_", "gho_", "ghs_"]),
    "huggingface": ("https://huggingface.co/api/whoami-v2",
                    {"Authorization": "Bearer {key}"}, ["hf_"]),
    "stripe": ("https://api.stripe.com/v1/balance",
               {"Authorization": "Bearer {key}"},
               ["sk_live_", "sk_test_", "rk_live_", "rk_test_"]),
}

COLOR = sys.stdout.isatty()
def c(txt, code): return f"\033[{code}m{txt}\033[0m" if COLOR else txt
OK, BAD, WARN = (lambda t: c(t, "32")), (lambda t: c(t, "31")), (lambda t: c(t, "33"))


def mask(key):
    return key[:6] + "…" + key[-4:] if len(key) > 12 else "****"


def detect(key):
    # Ordenar por longitud de prefijo para que "sk-ant-" gane a "sk-"
    candidates = [(p, name) for name, (_, _, prefixes) in PROVIDERS.items() for p in prefixes]
    for prefix, name in sorted(candidates, key=lambda x: -len(x[0])):
        if key.startswith(prefix):
            return name
    return None


def check(url, headers, key, timeout):
    hdrs = {k: v.replace("{key}", key) for k, v in headers.items()}
    hdrs.setdefault("User-Agent", "validar-apikey/1.0")
    url = url.replace("{key}", key)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(4096).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(4096).decode("utf-8", "replace")
    except urllib.error.URLError as e:
        return None, f"Error de red: {e.reason}"
    except TimeoutError:
        return None, "Tiempo de espera agotado"


def extract_message(body):
    try:
        data = json.loads(body)
    except ValueError:
        return body.strip()[:200]
    err = data.get("error") if isinstance(data, dict) else None
    if isinstance(err, dict):
        return err.get("message") or err.get("type") or json.dumps(err)[:200]
    if isinstance(err, str):
        return err
    if isinstance(data, dict) and "message" in data:
        return str(data["message"])
    return ""


def verdict(status, body):
    """Devuelve (código_salida, texto)."""
    if status is None:
        return 2, WARN("NO CONCLUYENTE") + f" – {body}"
    msg = extract_message(body)
    if 200 <= status < 300:
        return 0, OK("VÁLIDA") + f" (HTTP {status})"
    if status in (401, 403):
        return 1, BAD("INVÁLIDA o sin permisos") + f" (HTTP {status}) {msg}"
    if status == 429:
        low = msg.lower()
        if "quota" in low or "billing" in low or "credit" in low:
            return 0, WARN("VÁLIDA pero sin saldo/cuota") + f" (HTTP 429) {msg}"
        return 0, WARN("VÁLIDA pero con límite de peticiones") + f" (HTTP 429) {msg}"
    if status == 400 and ("api key" in msg.lower() or "api_key" in msg.lower()):
        return 1, BAD("INVÁLIDA") + f" (HTTP 400) {msg}"
    if status == 402:
        return 0, WARN("VÁLIDA pero requiere pago") + f" (HTTP 402) {msg}"
    return 2, WARN("NO CONCLUYENTE") + f" (HTTP {status}) {msg}"


def main():
    ap = argparse.ArgumentParser(description="Valida si una API key funciona.")
    ap.add_argument("key", nargs="?", help="API key (mejor no pasarla aquí: queda en el historial)")
    ap.add_argument("-p", "--provider", choices=sorted(PROVIDERS), help="Proveedor (si no, se autodetecta)")
    ap.add_argument("--url", help="Endpoint personalizado. Puede contener {key}")
    ap.add_argument("--header", action="append", default=[],
                    help='Cabecera personalizada, p.ej. "Authorization: Bearer {key}" (repetible)')
    ap.add_argument("-t", "--timeout", type=float, default=15)
    ap.add_argument("-v", "--verbose", action="store_true", help="Muestra parte de la respuesta")
    ap.add_argument("--list", action="store_true", help="Lista proveedores soportados")
    a = ap.parse_args()

    if a.list:
        for name, (url, _, pre) in PROVIDERS.items():
            print(f"  {name:12} {url}   prefijos: {', '.join(pre) or '-'}")
        return 0

    key = a.key or os.environ.get("API_KEY")
    if not key:
        if not sys.stdin.isatty():
            key = sys.stdin.readline()
        else:
            key = getpass.getpass("Introduce la API key (no se mostrará): ")
    key = key.strip()
    if not key:
        print(BAD("No se ha proporcionado ninguna clave."), file=sys.stderr)
        return 2

    if a.url:
        headers = {}
        for h in a.header:
            if ":" not in h:
                ap.error(f"Cabecera mal formada: {h}")
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
        if not headers and "{key}" not in a.url:
            headers = {"Authorization": "Bearer {key}"}
        targets = [("personalizado", a.url, headers)]
    else:
        name = a.provider or detect(key)
        if name:
            targets = [(name, *PROVIDERS[name][:2])]
        else:
            print(WARN("No se pudo detectar el proveedor; probando los que usan 'Bearer' genérico…"))
            targets = [(n, u, h) for n, (u, h, _) in PROVIDERS.items()
                       if n in ("openai", "mistral", "deepseek", "groq", "huggingface")]

    print(f"Clave: {mask(key)}")
    best = 2
    for name, url, headers in targets:
        status, body = check(url, headers, key, a.timeout)
        code, text = verdict(status, body)
        print(f"[{name}] {text}")
        if a.verbose and body:
            print("   ", body[:500].replace("\n", " "))
        if code == 0:
            return 0
        best = min(best, code) if code == 1 else best
    return best


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
