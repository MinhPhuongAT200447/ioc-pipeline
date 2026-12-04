import argparse
import math
import sqlite3
import sys

sys.path.insert(0, "src")
from ioc.scoring import PARAMS, parse_time, score_poly, score_exp

EDGES = [0, 6, 12, 24, 48, 72, 120, 240, 480, 10**9]
TAUS = [120, 168, 240, 360, 480, 720, 1000, 1440, 2160, 2880, 4320, 8640]
DELTAS = [0.2, 0.3, 0.5, 0.7, 1, 1.5, 2, 3, 5, 8, 12, 20]   # quy uoc code (mu = 1/delta)


def load(c, i, j):
    snaps = [r[0] for r in c.execute(
        "select distinct snapshot_at from urlhaus_snapshot order by snapshot_at")]
    sa, sb = snaps[i], snaps[j]
    ta, tb = parse_time(sa), parse_time(sb)
    gap = (tb - ta).total_seconds() / 3600
    first = {}
    for value, fs in c.execute(
        "select i.value, s.first_seen from ioc i join ioc_source s on s.ioc_id=i.id "
        "where i.ioc_type='url'"
    ):
        t = parse_time(fs)
        if value not in first or t < first[value]:
            first[value] = t
    a = dict(c.execute("select url, status from urlhaus_snapshot where snapshot_at=?", (sa,)))
    b = dict(c.execute("select url, status from urlhaus_snapshot where snapshot_at=?", (sb,)))
    bins = {}
    for u, s in a.items():
        if s != "online" or u not in first:
            continue
        st = b.get(u)
        if st is None:          # vang mat: khong tinh (cach tinh chat)
            continue
        age = max(0.0, (ta - first[u]).total_seconds() / 3600)
        k = next(x for x in range(len(EDGES) - 1) if EDGES[x] <= age < EDGES[x + 1])
        rec = bins.setdefault(k, [0, 0, 0.0])
        rec[0 if st == "online" else 1] += 1
        rec[2] += age
    rows = []
    for k in sorted(bins):
        on, off, tot_age = bins[k]
        n = on + off
        rows.append((k, n, on / n, tot_age / n))
    return sa, sb, gap, rows


def ratio(fn, age, gap, tau, delta):
    s0 = fn(1.0, age, tau, delta)
    if s0 <= 1e-12:
        return 0.0
    return fn(1.0, age + gap, tau, delta) / s0


def rmse(rows, pred):
    num = den = 0.0
    for k, n, emp, age in rows:
        e = pred(age) - emp
        num += n * e * e
        den += n
    return math.sqrt(num / den)


ap = argparse.ArgumentParser()
ap.add_argument("--fit", nargs=2, type=int, default=[0, -1], metavar=("I", "J"))
ap.add_argument("--test", nargs=2, type=int, default=None, metavar=("I", "J"))
args = ap.parse_args()

c = sqlite3.connect("data/ioc.sqlite")
sa, sb, gap, rows = load(c, *args.fit)
print(f"== FIT: {sa} -> {sb}  (cach {gap:.1f} gio), {sum(r[1] for r in rows)} URL (cach tinh chat) ==")

p0 = PARAMS["url"]
n_tot = sum(r[1] for r in rows)

# ---- exp: ham mu khong phu thuoc tuoi -> hang so
rbar = sum(n * emp for _, n, emp, _ in rows) / n_tot
t_half = gap * math.log(2) / -math.log(rbar)
print(f"\nExp tot nhat: ti le song moi {gap:.0f} gio = {rbar:.3f}  ->  nua doi ~ {t_half:.0f} gio")
print(f"  (tham so ban dau: nua doi = {p0['tau'] * 0.5 ** p0['delta']:.1f} gio)")
rm_exp0 = rmse(rows, lambda a: ratio(score_exp, a, gap, p0["tau"], p0["delta"]))
rm_exp1 = rmse(rows, lambda a: rbar)
print(f"  RMSE exp ban dau = {rm_exp0:.3f};  exp hieu chinh (hang so) = {rm_exp1:.3f}")

# ---- poly: tim luoi (tau, delta)
rm_poly0 = rmse(rows, lambda a: ratio(score_poly, a, gap, p0["tau"], p0["delta"]))
res = []
for tau in TAUS:
    for d in DELTAS:
        res.append((rmse(rows, lambda a, tau=tau, d=d: ratio(score_poly, a, gap, tau, d)), tau, d))
res.sort()
best = res[0]
print(f"\nPoly ban dau (tau={p0['tau']}, delta={p0['delta']}): RMSE = {rm_poly0:.3f}")
print("Poly: 5 to hop tot nhat tren luoi")
for r, tau, d in res[:5]:
    print(f"  tau={tau:5d}  delta={d:5.1f}  RMSE={r:.3f}")

print("\ntuoi_tb   n   thuc_nghiem  poly_bd  poly_fit  exp_fit")
for k, n, emp, age in rows:
    pb = ratio(score_poly, age, gap, p0["tau"], p0["delta"])
    pf = ratio(score_poly, age, gap, best[1], best[2])
    print(f"{age:7.1f} {n:5d}   {emp:9.3f}   {pb:7.3f}  {pf:7.3f}  {rbar:7.3f}")

# ---- kiem tra ngoai mau (neu co)
if args.test:
    ta_, tb_, gap2, rows2 = load(c, *args.test)
    n2 = sum(r[1] for r in rows2)
    print(f"\n== TEST: {ta_} -> {tb_}  (cach {gap2:.1f} gio), {n2} URL ==")
    r_exp_test = math.exp(-math.log(2) / t_half * gap2)
    print(f"RMSE poly ban dau   = {rmse(rows2, lambda a: ratio(score_poly, a, gap2, p0['tau'], p0['delta'])):.3f}")
    print(f"RMSE poly hieu chinh= {rmse(rows2, lambda a: ratio(score_poly, a, gap2, best[1], best[2])):.3f}")
    print(f"RMSE exp ban dau    = {rmse(rows2, lambda a: ratio(score_exp, a, gap2, p0['tau'], p0['delta'])):.3f}")
    print(f"RMSE exp hieu chinh = {rmse(rows2, lambda a: r_exp_test):.3f}")