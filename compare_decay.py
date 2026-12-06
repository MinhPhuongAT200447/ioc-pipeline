import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, "src")
from dotenv import load_dotenv
from pymisp import PyMISP

from ioc.scoring import PARAMS, score_poly

load_dotenv()
m = PyMISP(os.environ["MISP_URL"], os.environ["MISP_KEY"], ssl=False)
t0 = datetime.now(timezone.utc)
r = m.search(controller="attributes", type_attribute="ip-dst", limit=3000,
             includeDecayScore=True, decayingModel=1, pythonify=False)
t1 = datetime.now(timezone.utc)
now = t0 + (t1 - t0) / 2
p = PARAMS["ip"]

diffs = []
for a in r["Attribute"]:
    ds = a.get("decay_score") or []
    if not ds or not a.get("last_seen"):
        continue
    last = datetime.fromisoformat(a["last_seen"])
    t = max(0.0, (now - last).total_seconds() / 3600)
    ours = score_poly(100, t, p["tau"], p["delta"])
    diffs.append(abs(ours - ds[0]["score"]))

print("so Attribute so sanh:", len(diffs))
print("sai khac lon nhat:", round(max(diffs), 4), "| trung binh:", round(sum(diffs) / len(diffs), 5))