"""Chay tron quy trinh: collect -> whitelist -> enrich -> score -> export -> misp."""
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOG = ROOT / "logs" / "pipeline.log"

# (ten buoc, tham so). Thu tu quan trong: collect, whitelist, enrich, score.
STEPS = [
    ("collect",   ["collect"]),
    ("whitelist", ["whitelist"]),
    ("enrich_ab", ["enrich", "--service", "abuseipdb", "--types", "ip", "--limit", "900"]),
    ("enrich_vt", ["enrich", "--service", "virustotal", "--limit", "400",
                   "--online-only", "--max-age-h", "48"]),
    ("score",     ["score"]),
    ("export",    ["export"]),
    ("misp",      ["misp"]),
    ('misp_push', ['misp_push']),
]


def _log(msg):
    LOG.parent.mkdir(exist_ok=True)
    line = f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}"
    print(line.encode("ascii", "replace").decode())
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def run_all(skip=()):
    results = {}
    for name, args in STEPS:
        if name in skip:
            continue
        t0 = time.time()
        env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
        p = subprocess.run([sys.executable, str(ROOT / "run.py"), *args],
                           cwd=ROOT, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env=env)
        dt = time.time() - t0
        results[name] = p.returncode
        tail = (p.stdout.strip().splitlines() or [""])[-1]
        _log(f"[{name}] rc={p.returncode} {dt:.0f}s {tail}")
        if p.returncode != 0:
            _log(f"[{name}] stderr: {p.stderr.strip()[-500:]}")
    ok = all(rc == 0 for rc in results.values())
    _log("DONE " + ("OK" if ok else f"CO LOI: {[k for k, v in results.items() if v]}"))
    return 0 if ok else 1