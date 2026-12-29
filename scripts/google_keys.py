#!/usr/bin/env python3
"""Kept for older scripts: same as `oidc_keys.py google`."""
import runpy
import sys

sys.argv = [sys.argv[0], "google"]
runpy.run_path(__file__.replace("google_keys.py", "oidc_keys.py"), run_name="__main__")
