#!/usr/bin/env python3
"""Check authorized API keys using Python's standard library."""
import argparse
import getpass
import math
import os
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

PROVIDERS = {
    "anthropic": ("https://api.anthropic.com/v1/models",
                  {"x-api-key": "{key}", "anthropic-version": "2023-06-01"},
                  ["sk-ant-"]),
    "openrouter": ("https://openrouter.ai/api/v1/key",
                   {"Authorization": "Bearer {key}"}, ["sk-or-"]),
    "openai": ("https://api.openai.com/v1/models",
               {"Authorization": "Bearer {key}"}, ["sk-proj-"]),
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

def colored(text, code):
    return f"\033[{code}m{text}\033[0m" if COLOR else text

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def detect(key):
    candidates = [(prefix, name) for name, (_, _, prefixes) in PROVIDERS.items()
                  for prefix in prefixes]
    for prefix, name in sorted(candidates, key=lambda x: -len(x[0])):
        if key.startswith(prefix):
            return name
    return None

def check(url, headers, key, timeout):
    # Never place credentials in URLs or follow redirects.
    try:
        parts = urlsplit(url)
        if (parts.scheme != "https" or not parts.hostname or parts.username
                or parts.password or "{key}" in url or key in url):
            return None
        hdrs = {k: v.replace("{key}", key) for k, v in headers.items()}
        hdrs.setdefault("User-Agent", "api-key-validator/1.1")
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(req, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        return status
    except (OSError, ValueError, UnicodeError):
        return None

def verdict(status, custom=False):
    if status is None:
        return 2, "INCONCLUSIVE: network error or unsafe endpoint"
    if 200 <= status < 300:
        if custom:
            return 2, "Request accepted; custom endpoint authentication not verified"
        return 0, "Request accepted (key appears valid)"
    if status == 401:
        return 1, "Authentication rejected"
    if status == 403:
        return 2, "Access denied or insufficient permissions"
    if status == 429:
        return 2, "INCONCLUSIVE: rate limit or quota"
    if status == 402:
        return 2, "INCONCLUSIVE: payment required"
    if 300 <= status < 400:
        return 2, "INCONCLUSIVE: redirect blocked"
    return 2, "INCONCLUSIVE"

def main():
    ap = argparse.ArgumentParser(description="Check an API key you are authorized to use.")
    ap.add_argument("key", nargs="?", help="Avoid: may appear in shell history and process lists")
    ap.add_argument("-p", "--provider", choices=sorted(PROVIDERS))
    ap.add_argument("--url", help="Trusted custom HTTPS endpoint (no credentials in URL)")
    ap.add_argument("--header", action="append", default=[], help="Custom header with {key} placeholder")
    ap.add_argument("-t", "--timeout", type=float, default=15)
    ap.add_argument("-v", "--verbose", action="store_true", help="Show safe request metadata only")
    ap.add_argument("--list", action="store_true", help="List supported providers")
    a = ap.parse_args()
    if a.list:
        for name, (url, _, _) in PROVIDERS.items():
            print(f"  {name:12} {url}")
        return 0
    if not math.isfinite(a.timeout) or a.timeout <= 0:
        ap.error("Timeout must be positive and finite")
    if a.url and a.provider or a.header and not a.url:
        ap.error("Use either a provider or a custom endpoint; custom headers require --url")
    key = a.key or os.environ.get("API_KEY")
    if not key:
        key = getpass.getpass("API key (hidden): ") if sys.stdin.isatty() else sys.stdin.readline()
    key = key.strip()
    if not key or any(ord(ch) < 33 or ord(ch) > 126 for ch in key):
        print("Missing or malformed API key", file=sys.stderr)
        return 2
    if a.url:
        name, url = "custom", a.url
        headers = {}
        for h in a.header:
            if ":" not in h:
                ap.error("Malformed custom header")
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
        headers = headers or {"Authorization": "Bearer {key}"}
        if not any("{key}" in v for v in headers.values()):
            ap.error("Custom headers must include a {key} placeholder")
    else:
        name = a.provider or detect(key)
        if not name:
            print("Provider not recognized. Choose one with --provider or see --list.")
            return 2
        url, headers, _ = PROVIDERS[name]
    # Confirm inferred destinations; prefixes are not proof of ownership.
    if not a.provider and not a.url:
        if not sys.stdin.isatty():
            print("Specify --provider for non-interactive use.")
            return 2
        if input(f"Send key to {name}? [y/N] ").strip().lower() != "y":
            return 2
    if a.verbose:
        print(f"Provider: {name}; method: GET; timeout: {a.timeout:g}s; redirects disabled")
    status = check(url, headers, key, a.timeout)
    code, message = verdict(status, custom=bool(a.url))
    suffix = f" (HTTP {status})" if status is not None else ""
    print(f"[{name}] " + colored(message + suffix, {0: "32", 1: "31", 2: "33"}[code]))
    return code

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
