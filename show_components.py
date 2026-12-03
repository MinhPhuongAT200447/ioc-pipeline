import sqlite3
import sys

sys.path.insert(0, "src")
from ioc.scoring import components, _norm_conf

c = sqlite3.connect("data/ioc.sqlite")
combos = {}
rows = c.execute(
    "select i.id, i.ioc_type from ioc i join score s on s.ioc_id=i.id "
    "where s.model='poly'"
).fetchall()
for ioc_id, typ in rows:
    confs=[r[0] for r in c.execute(
        "select confidence from ioc_source where ioc_id=? and confidence is not null", (ioc_id,)
    )]
    c_s = _norm_conf(max(confs)) if confs else None
    enr = dict(c.execute(
        "select service, payload from enrichment where ioc_id=? and status='ok'", (ioc_id,)
    ))

    cs, vt, ab = components(c_s, enr.get("virustotal"), enr.get("abuseipdb"))
    key = (typ,
           "C_s" if cs is not None else "-",
           "VT" if vt is not None else "-",
           "AB" if ab is not None else "-")

    combos[key] = combos.get(key, 0) + 1

print("type C_s VT AB so_IoC")
for k in sorted(combos):
    print(*k, combos[k])

print()
print("Mau 5 URL diem 100: c_s, d_vt")

for(v,) in c.execute(
    "select i.id from ioc i join score s on s.ioc_id=i.id "
    "where i.ioc_type='url' and s.model='poly' order by s.s_base DESC LIMIT 5"
):
    confs = [r[0] for r in c.execute(
        "select confidence from ioc_source where ioc_id=? and confidence is not null", (v,)
    )]

    enr = dict(c.execute(
        "select service, payload from enrichment where ioc_id=? and status='ok'", (v,)
    ))

    print(v, confs, "co_VT" if "virustotal" in enr else "khong_VT")