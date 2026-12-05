import json
import math
import sqlite3
import sys

sys.path.insert(0, "src")
from ioc.scoring import _norm_conf

c = sqlite3.connect("data/ioc.sqlite")


def data_of(payload):
    obj = json.loads(payload)
    return obj.get("data", obj)


def vt_ratio(payload, drop_undetected):
    st = data_of(payload).get("attributes", {}).get("last_analysis_stats", {})
    keys = ["malicious", "suspicious", "harmless"] + ([] if drop_undetected else ["undetected"])
    n = sum(st.get(k, 0) for k in keys)
    return st.get("malicious", 0) / n if n else None


def ab_score(payload, zero_as_missing):
    d = data_of(payload)
    if d.get("totalReports", 0) > 0 or not zero_as_missing:
        return d.get("abuseConfidenceScore", 0) / 100
    return None


def sbase(raw, v):
    c_s, vt, ab = raw
    parts = []
    if c_s is not None:
        parts.append((v["ws"], c_s))
    if vt:
        d = vt_ratio(vt, v["drop_undet"])
        if d is not None:
            parts.append((v["wv"], d))
    if ab:
        d = ab_score(ab, v["zero_missing"])
        if d is not None:
            parts.append((v["wa"], d))
    parts = [(w, x) for w, x in parts if w > 0]
    if not parts:
        return None
    return 100 * sum(w * x for w, x in parts) / sum(w for w, _ in parts)


def ranks(xs):
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    r = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            r[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return r


def spearman(a, b):
    ra, rb = ranks(a), ranks(b)
    ma, mb = sum(ra) / len(ra), sum(rb) / len(rb)
    num = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    da = math.sqrt(sum((x - ma) ** 2 for x in ra))
    db = math.sqrt(sum((y - mb) ** 2 for y in rb))
    return num / (da * db) if da and db else float("nan")


# gom du lieu tho cho moi IoC chua bi loai
raw = {}
for ioc_id, in c.execute("select id from ioc where whitelisted != 1"):
    confs = [r[0] for r in c.execute(
        "select confidence from ioc_source where ioc_id=? and confidence is not null", (ioc_id,))]
    c_s = _norm_conf(max(confs)) if confs else None
    enr = dict(c.execute(
        "select service, payload from enrichment where ioc_id=? and status='ok'", (ioc_id,)))
    raw[ioc_id] = (c_s, enr.get("virustotal"), enr.get("abuseipdb"))

BASE = dict(ws=1, wv=1, wa=1, drop_undet=False, zero_missing=True)
VARIANTS = {
    "VT nang gap doi (wv=2)": dict(BASE, wv=2),
    "AbuseIPDB nang gap doi (wa=2)": dict(BASE, wa=2),
    "C_s nhe mot nua (ws=0.5)": dict(BASE, ws=0.5),
    "bo C_s (ws=0)": dict(BASE, ws=0),
    "D_ab phuong an A (0 bao cao = 0)": dict(BASE, zero_missing=False),
    "D_vt bo undetected (cong thuc cu)": dict(BASE, drop_undet=True),
}

base = {i: sbase(r, BASE) for i, r in raw.items()}
base = {i: s for i, s in base.items() if s is not None}
enriched = {i for i in base if raw[i][1] or raw[i][2]}
print(f"Co s_base goc: {len(base)} IoC, trong do co lam giau (VT hoac AbuseIPDB): {len(enriched)}\n")

for title, ids in (("TAT CA IoC DA CHAM", set(base)), ("CHI IoC CO LAM GIAU", enriched)):
    print(f"== {title} ==")
    print("bien the                              n_chung spearman  |delta| TB  doi_to_ids  bi_loai")
    for name, v in VARIANTS.items():
        var = {i: sbase(raw[i], v) for i in ids}
        common = [i for i in ids if var[i] is not None]
        lost = len(ids) - len(common)
        a = [base[i] for i in common]
        b = [var[i] for i in common]
        rho = spearman(a, b) if len(common) > 2 else float("nan")
        mad = sum(abs(x - y) for x, y in zip(a, b)) / len(common) if common else float("nan")
        flips = sum(1 for x, y in zip(a, b) if (x >= 50) != (y >= 50))
        print(f"{name:36s} {len(common):7d}  {rho:7.3f}  {mad:9.1f}  {flips:9d}  {lost:7d}")
    print()