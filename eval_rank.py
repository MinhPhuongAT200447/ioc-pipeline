import random
import sqlite3
import sys

sys.path.insert(0, "src")
from ioc.scoring import PARAMS, parse_time, components, s_base, score_poly, score_exp, _norm_conf

MAX_LAG_H = 4   # anh chup moc phai nam trong 4 gio truoc luc lam giau

c = sqlite3.connect("data/ioc.sqlite")
snaps = [r[0] for r in c.execute(
    "select distinct snapshot_at from urlhaus_snapshot order by snapshot_at")]
times = [parse_time(s) for s in snaps]
status = {s: dict(c.execute("select url, status from urlhaus_snapshot where snapshot_at=?", (s,)))
          for s in snaps}
last = snaps[-1]
p = PARAMS["url"]

rows = c.execute("""
    select i.id, i.value, e.fetched_at, e.payload
    from enrichment e join ioc i on i.id = e.ioc_id
    where e.service='virustotal' and e.status='ok' and i.ioc_type='url'
""").fetchall()

skip = {"khong_co_anh_chup_truoc": 0, "khong_online_o_moc": 0, "vang_mat_o_cuoi": 0, "khong_diem": 0}
data = []
for ioc_id, value, fetched, payload in rows:
    ft = parse_time(fetched)
    k = None
    for x, t in enumerate(times):
        if t <= ft and (ft - t).total_seconds() / 3600 <= MAX_LAG_H:
            k = x
    if k is None or k == len(snaps) - 1:
        skip["khong_co_anh_chup_truoc"] += 1
        continue
    if status[snaps[k]].get(value) != "online":
        skip["khong_online_o_moc"] += 1
        continue
    outcome = status[last].get(value)
    if outcome is None:
        skip["vang_mat_o_cuoi"] += 1
        continue
    confs = [r[0] for r in c.execute(
        "select confidence from ioc_source where ioc_id=? and confidence is not null", (ioc_id,))]
    c_s = _norm_conf(max(confs)) if confs else None
    cs, d_vt, _ = components(c_s, payload, None)
    base = s_base(cs, d_vt, None)
    if base is None:
        skip["khong_diem"] += 1
        continue
    fs = min(parse_time(r[0]) for r in c.execute(
        "select first_seen from ioc_source where ioc_id=?", (ioc_id,)))
    age = max(0.0, (times[k] - fs).total_seconds() / 3600)
    data.append({
        "y": 1 if outcome == "offline" else 0,
        "age": age,
        "s_base": base,
        "d_vt": d_vt if d_vt is not None else base / 100,
        "poly": score_poly(base, age, p["tau"], p["delta"]),
        "exp": score_exp(base, age, p["tau"], p["delta"]),
        "tuoi": -age,
        "ngau_nhien": random.random(),
    })

n_off = sum(d["y"] for d in data)
horizon = (times[-1] - times[0]).total_seconds() / 3600
print(f"Anh chup cuoi: {last}")
print(f"Mau: {len(data)} URL, trong do offline o anh chup cuoi: {n_off}")
print("Bo qua:", skip)
print("\nTi le offline theo nhom tuoi (gio) tai moc cham:")
for lo, hi in ((0, 6), (6, 12), (12, 24), (24, 10**9)):
    grp = [d for d in data if lo <= d["age"] < hi]
    if grp:
        off = sum(d["y"] for d in grp)
        print(f"  {lo}-{hi if hi < 10**9 else 'inf'}: n={len(grp)}, offline={off} ({100 * off / len(grp):.1f}%)")
if n_off < 10:
    print("CANH BAO: so URL offline qua it, AUC rat bat on.")


def auc(items, key):
    pos = [-d[key] for d in items if d["y"] == 1]   # diem thap -> kha nang offline cao
    neg = [-d[key] for d in items if d["y"] == 0]
    if not pos or not neg:
        return float("nan")
    s = 0.0
    for a in pos:
        for b in neg:
            s += 1.0 if a > b else 0.5 if a == b else 0.0
    return s / (len(pos) * len(neg))


random.seed(1)
print("\ndu_bao                   AUC    KTC95% (bootstrap)")
for key, label in [("s_base", "S_base (khong suy giam)"), ("d_vt", "chi D_vt"),
                   ("poly", "poly goc"), ("exp", "exp goc"),
                   ("tuoi", "chi dung tuoi"), ("ngau_nhien", "ngau nhien")]:
    a = auc(data, key)
    boots = []
    for _ in range(1000):
        samp = [random.choice(data) for _ in data]
        v = auc(samp, key)
        if v == v:
            boots.append(v)
    boots.sort()
    lo, hi = boots[int(0.025 * len(boots))], boots[int(0.975 * len(boots))]
    print(f"{label:24s} {a:.3f}  [{lo:.3f}, {hi:.3f}]")