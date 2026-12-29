#!/usr/bin/env python3
"""Prints a provider's current RS256 sign-in keys as "<kid> <modulus-hex>" lines.
  python3 scripts/oidc_keys.py google
  python3 scripts/oidc_keys.py microsoft      (personal accounts)
Standard library only (falls back to curl when Python lacks root certificates on macOS)."""
import base64
import json
import subprocess
import sys
import urllib.request

URLS = {
    "google": "https://www.googleapis.com/oauth2/v3/certs",
    "microsoft": "https://login.microsoftonline.com/consumers/discovery/v2.0/keys",
}


def b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def fetch(url: str) -> dict:
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return json.load(r)
    except Exception:
        out = subprocess.run(["curl", "-fsS", "--max-time", "20", url], check=True, capture_output=True)
        return json.loads(out.stdout)


provider = sys.argv[1] if len(sys.argv) > 1 else "google"
for k in fetch(URLS[provider])["keys"]:
    if k.get("kty") != "RSA" or k.get("e") != "AQAB" or k.get("alg", "RS256") != "RS256" or k.get("use", "sig") != "sig":
        continue
    n = b64url(k["n"])
    if len(n) == 257 and n[0] == 0:
        n = n[1:]
    if len(n) == 256:
        print(k["kid"], n.hex())
