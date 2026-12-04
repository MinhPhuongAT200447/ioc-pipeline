import sqlite3
import sys
from collections import Counter

sys.path.insert(0, "src")
from ioc.scoring import PARAMS, parse_time, score_poly, score_exp

c = sqlite3.connect("data/ioc.sqlite")
snaps = [r[0] for r in c.execute(
    "select distinct snapshot_at from urlhaus_snapshot order by snapshot_at")]
s1, s2 = snaps[0], snaps[-1]
t1, t2 = parse_time(s1), parse_time(s2)
gap = (t2 - t1).total_seconds() / 3600
print(f"Cap anh chup: {s1} -> {s2}  (cach {gap:.1f} gio)")

first = {}
for value, fs in c.execute(
    "select i.value, s.first_seen from ioc i join ioc_source s on s.ioc_id=i.id "
    "where i.ioc_type='url'"
):
    t = parse_time(fs)
    if value not in first or t < first[value]:
        first[value] = t

st1 = dict(c.execute("select url, status from urlhaus_snapshot where snapshot_at=?", (s1,)))
st2 = dict(c.execute("select url, status from urlhaus_snapshot where snapshot_at=?", (s2,)))

edges = [0, 6, 12, 24, 48, 72, 120, 240, 480, 10**9]
p = PARAMS["url"]
rows = {}
missing = 0
for u, s in st1.items():
    if s != "online":
        continue
    if u not in first:
        missing += 1
        continue
    age = (t1 - first[u]).total_seconds() / 3600
    if age < 0:
        age = 0
    b = next(i for i in range(len(edges) - 1) if edges[i] <= age < edges[i + 1])
    rows.setdefault(b, Counter())[st2.get(u, "vang_mat")] += 1

print(f"URL online khong co first_seen: {missing}\n")
print("tuoi(gio)   n    online offline vang  surv_chat surv_rong  poly   exp")
for b in sorted(rows):
    lo, hi = edges[b], edges[b + 1]
    cnt = rows[b]
    n = sum(cnt.values())
    on, off, ab = cnt["online"], cnt["offline"], cnt["vang_mat"]
    strict = on / (on + off) if on + off else float("nan")
    broad = on / n
    mid = (lo + min(hi, 720)) / 2
    pp = score_poly(1, mid + gap, p["tau"], p["delta"]) / max(score_poly(1, mid, p["tau"], p["delta"]), 1e-9)
    pe = score_exp(1, mid + gap, p["tau"], p["delta"]) / score_exp(1, mid, p["tau"], p["delta"])
    label = f"{lo}-{hi if hi < 10**9 else 'inf'}"
    print(f"{label:10s} {n:5d} {on:6d} {off:7d} {ab:5d}  {strict:8.3f} {broad:9.3f} {pp:6.3f} {pe:6.3f}")