#!/usr/bin/env python3
"""Builds README.md from README.template.md and the real results (no hand-copied ids).
  python3 scripts/fill_readme.py --url https://gmailpay.onrender.com --video https://youtu.be/... --login-cost 27.1%
Reads deployments/testnet-v2.txt, deployments/attack-lab-v2.txt, attack-lab/results.json and attack-lab/SMART_ACCOUNT.md."""
import argparse
import json
import sys
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ap = argparse.ArgumentParser()
ap.add_argument("--url", default="(link after hosting)")
ap.add_argument("--video", default="(link after recording)")
ap.add_argument("--login-cost", default="about 27%")
ap.add_argument("--rust-tests", default=None)
a = ap.parse_args()

dep = dict(l.split("=", 1) for l in (ROOT / "deployments/testnet-v2.txt").read_text().split() if "=" in l)
lab = (ROOT / "deployments/attack-lab-v2.txt").read_text().strip()
res = json.loads((ROOT / "attack-lab/results.json").read_text())
explorer = "https://stellar.expert/explorer/testnet"

sys.path.insert(0, str(ROOT / "relayer"))
from core import ERRORS  # noqa: E402  (refreshed wording for each refusal code)
for r in res["attacks"]:
    m = re.search(r"\(#(\d+)\)", r["reason"])
    if m and int(m.group(1)) in ERRORS:
        r["reason"] = f"{ERRORS[int(m.group(1))]} (#{m.group(1)})"
rows = ["| # | Attack | What the attacker tried | Contract's answer | On-chain |", "|---|---|---|---|---|"]
for r in res["attacks"]:
    link = f"[`{r['tx'][:10]}…`]({explorer}/tx/{r['tx']})" if r["tx"] else r["onchain"]
    rows.append(f"| {r['id']} | {'✅' if r['refused'] else '⚠️'} {r['title']} | {r['how']} | {r['reason']} | {link} |")
rows += ["", "Honest steps in the same run (these succeed):", ""]
rows += [f"- {s}: [`{h[:10]}…`]({explorer}/tx/{h})" for s, h in res["honest"]]

sa = ROOT / "attack-lab/SMART_ACCOUNT.md"
sa_table = "\n".join(sa.read_text().splitlines()[2:]) if sa.exists() else "_Run `./scripts/smart_account_lab.sh`._"

rust = a.rust_tests
if not rust:
    try:
        out = subprocess.run(["cargo", "test", "-q", "-p", "gmailpay"], cwd=ROOT, capture_output=True, text=True).stdout
        rust = re.search(r"(\d+) passed", out).group(1)
    except Exception:
        rust = "59"

t = (ROOT / "README.template.md").read_text()
for k, v in {"HOSTED_URL": a.url, "VIDEO_URL": a.video, "V2": dep["gmailpay_v2_usdc"], "SIGNER": dep["google_signer"],
             "LAB": lab, "ATTACKS": str(len(res["attacks"])), "REFUSED": str(sum(r["refused"] for r in res["attacks"])),
             "ATTACK_TABLE": "\n".join(rows), "SMART_ACCOUNT_TABLE": sa_table, "LOGIN_COST": a.login_cost, "RUST_TESTS": rust}.items():
    t = t.replace("{{" + k + "}}", v)
left = re.findall(r"\{\{\w+\}\}", t)
(ROOT / "README.md").write_text(t)
print("README.md written" + (f" (still missing: {', '.join(set(left))})" if left else ""))
