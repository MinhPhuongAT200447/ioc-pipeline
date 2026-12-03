import csv
import os

from ioc.scoring import components, _norm_conf

def export_csv(conn, path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    q = """
    SELECT i.id, i.ioc_type, i.value, i.malware, i.whitelisted,
           p.s_base, p.score, p.expired, e.score, e.expired
    FROM ioc i
    JOIN score p ON p.ioc_id = i.id AND p.model = 'poly'
    JOIN score e ON e.ioc_id = i.id AND e.model = 'exp'
    ORDER BY p.score DESC
    """
    n = 0
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["ioc_type", "value", "malware", "whitelisted", "comp",
                    "s_base", "score_poly", "expired_poly", "score_exp", "expired_exp"])
        for (ioc_id, typ, val, mal, wl, base, sp, xp, se, xe) in conn.execute(q).fetchall():
            confs = [r[0] for r in conn.execute(
                "SELECT confidence FROM ioc_source WHERE ioc_id=? AND confidence IS NOT NULL", (ioc_id,))]
            c_s = _norm_conf(max(confs)) if confs else None
            enr = dict(conn.execute(
                "SELECT service, payload FROM enrichment WHERE ioc_id=? AND status='ok'", (ioc_id,)))
            cs, vt, ab = components(c_s, enr.get("virustotal"), enr.get("abuseipdb"))
            comp = "+".join(n for n, v in (("C_s", cs), ("VT", vt), ("AB", ab)) if v is not None)
            w.writerow([typ, val, mal, wl, comp, round(base, 1),
                        round(sp, 1), xp, round(se, 1), xe])
            n += 1
    return n