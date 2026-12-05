import sqlite3

c = sqlite3.connect("data/ioc.sqlite")
latest = c.execute("select max(snapshot_at) from urlhaus_snapshot").fetchone()[0]
print("Anh chup moi nhat:", latest)
for h in (6, 12, 24, 48):
    n = c.execute("""
        select count(*) from (
          select i.id from ioc i join ioc_source s on s.ioc_id=i.id
          left join enrichment e on e.ioc_id=i.id and e.service='virustotal'
          where i.ioc_type='url' and i.whitelisted != 1 and e.ioc_id is null
            and i.value in (select url from urlhaus_snapshot
                            where snapshot_at=? and status='online')
          group by i.id
          having (julianday('now') - julianday(min(s.first_seen))) * 24 <= ?)
        """, (latest, h)).fetchone()[0]
    print(f"URL online, chua lam giau, tuoi <= {h:2d} gio: {n}")