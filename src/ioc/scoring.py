"""Tinh diem tin cay IoC: S_base (nguon + VT + AbuseIPDB) roi suy giam theo thoi gian."""
import json
import math
from datetime import datetime, timezone

# tau: gio het han; delta: he so (quy uoc code: mu 1/delta). half-life = tau * 0.5**delta

PARAMS = {
    "ip": {"tau": 168, "delta": 1.82},
    "domain": {"tau": 168, "delta": 1.82},
    "url": {"tau": 120, "delta": 0.77},
    "sha256": {"tau": 1440, "delta": 3.33}
}

W_S, W_V, W_A = 1.0, 1.0, 1.0
THETA = 20.0
KAPPA = 0.5
USE_AB_ZERO_AS_MISSING = True

def parse_time(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc) \
        if s.endswith("Z") or "+" in s[10:] else datetime.fromisoformat(s).replace(tzinfo=timezone.utc)

def vt_ratio(stats):
    n = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
    return stats.get("malicious", 0) / n if n else None

def _data(payload):
    obj = json.loads(payload)
    return obj.get("data", obj)

def components(c_s, vt_payload, ab_payload):
    d_vt = d_ab = None
    if vt_payload:
        attrs = _data(vt_payload).get("attributes", {})
        d_vt = vt_ratio(attrs.get("last_analysis_stats", {}))
    if ab_payload:
        d = _data(ab_payload)
        if d.get("totalReports", 0) > 0 or not USE_AB_ZERO_AS_MISSING:
            d_ab = d.get("abuseConfidenceScore", 0)/100
    return c_s, d_vt, d_ab

def s_base(c_s, d_vt, d_ab):
    parts = [(W_S, c_s), (W_V, d_vt), (W_A, d_ab)]
    parts = [(w, v) for w, v in parts if v is not None]
    if not parts:
        return None
    return 100*sum(w * v for w, v in parts) / sum(w for w, _ in parts)

def score_poly(s0, t, tau, delta):
    if t >= tau:
        return 0.0
    return s0 * (1 - (t / tau) ** (1 / delta))

def score_exp(s0, t, tau, delta):
    t_half = tau * 0.5 ** delta
    return s0 * math.exp(-math.log(2) / t_half * t)

MODELS = {"poly": score_poly, "exp": score_exp}

def _norm_conf(x):
    if x is None:
        return None
    return x / 100 if x > 1 else x

def compute_all(conn, now=None):
    now = now or datetime.now(timezone.utc)
    rows = conn.execute("select id, ioc_type, whitelisted from ioc where whitelisted != 1").fetchall()
    out = {"scored": 0, "skipped": 0}
    for ioc_id, typ, wl in rows:
        confs = [r[0] for r in conn.execute(
            "select confidence from ioc_source where ioc_id=? and confidence is not null", (ioc_id,)
        )]
        c_s = _norm_conf(max(confs)) if confs else None
        enr = dict(conn.execute(
            "select service, payload from enrichment where ioc_id=? and status='ok'", (ioc_id,)
        ))
        _, d_vt, d_ab = components(c_s, enr.get("virustotal"), enr.get("abuseipdb"))
        base = s_base(c_s, d_vt, d_ab)
        if base is None:
            out["skipped"] += 1
            continue
        if wl == 2:
            base *= KAPPA
        last = conn.execute("select max(last_seen) from ioc_source where ioc_id=?", (ioc_id,)).fetchone()[0]
        t = max(0.0, (now - parse_time(last)).total_seconds() / 3600)
        p = PARAMS[typ]
        for name, fn in MODELS.items():
            s = fn(base, t, p["tau"], p["delta"])
            expired = int(t >= p["tau"] or s <= THETA)
            conn.execute(
                "insert or replace into score(ioc_id, model, s_base, score, expired, computed_at) "
                "values (?,?,?,?,?,?)", (ioc_id, name, base, s, expired, now.isoformat())
            )
        out["scored"] += 1
    conn.commit()
    return out
