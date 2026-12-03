import json
import os
from datetime import datetime, timezone
from ioc.scoring import parse_time

# ioc_type -> (kieu thuoc tinh MISP, category)
MAP = {
    "ip": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"),
    "sha256": ("sha256", "Payload delivery"),
}
TO_IDS_MIN = 50.0   # lua chon cua de tai: diem >= 50 thi danh dau to_ids


def export_misp(conn, outdir="out"):
    os.makedirs(outdir, exist_ok=True)
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    summary = {}
    for typ, (mtype, cat) in MAP.items():
        rows = conn.execute("""
            SELECT i.id, i.value, i.malware, p.s_base, p.score, e.score,
                   (SELECT MIN(first_seen) FROM ioc_source WHERE ioc_id=i.id),
                   (SELECT MAX(last_seen)  FROM ioc_source WHERE ioc_id=i.id)
            FROM ioc i
            JOIN score p ON p.ioc_id=i.id AND p.model='poly'
            JOIN score e ON e.ioc_id=i.id AND e.model='exp'
            WHERE i.ioc_type=? AND i.whitelisted != 1 AND p.expired = 0
            ORDER BY p.score DESC
        """, (typ,)).fetchall()
        attrs = []
        for _id, value, malware, base, sp, se, first, last in rows:
            if first and last and parse_time(last) < parse_time(first):
                last = first
            attrs.append({
                "type": mtype,
                "category": cat,
                "value": value,
                "to_ids": sp >= TO_IDS_MIN,
                "distribution": "0",
                "first_seen": first,
                "last_seen": last,
                "comment": (f"s_base={base:.1f}; poly={sp:.1f}; exp={se:.1f}; "
                            f"malware={malware or 'n/a'}"),
            })
        event = {"Event": {
            "info": f"IoC pipeline - {typ} ({today})",
            "date": today,
            "threat_level_id": "3",
            "analysis": "0",
            "distribution": "0",
            "Tag": [{"name": "tlp:white"}],
            "Attribute": attrs,
        }}
        path = os.path.join(outdir, f"misp_{typ}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(event, f, ensure_ascii=False, indent=1)
        summary[typ] = len(attrs)
    return summary