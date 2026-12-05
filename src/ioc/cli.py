import sys
import argparse
import os
from collections import Counter
from datetime import datetime, timezone

from dotenv import load_dotenv

from .collect import fetch_threatfox, fetch_urlhaus, make_session
from .db import connect, snapshot_urlhaus, store

from .whitelist import apply as apply_whitelist, load_domains

from .enrich import run_enrichment

def cmd_collect(conn, days: int) -> None:
    session = make_session()
    tf = fetch_threatfox(session, days)
    uh = fetch_urlhaus(session)
    n_tf, n_uh = store(conn, tf), store(conn, uh)
    snapshot_urlhaus(conn, uh)

    conn.execute('insert into run_log (started_at, stage, n_in, n_out, note) values (?,?,?,?,?)',
                 (datetime.now(timezone.utc).isoformat(), 'collect', len(tf) + len(uh),
                  n_tf + n_uh, f'threatfox={len(tf)} urlhaus={len(uh)}'))
    conn.commit()
    print('ThreatFox:', len(tf), dict(Counter(r['type'] for r in tf)))
    print('URLhaus  :', len(uh))
    print('Tổng IoC trong cơ sở dữ liệu:', conn.execute('SELECT COUNT(*) FROM ioc').fetchone()[0])

def cmd_whitelist(conn, tranco: str, top_n: int) -> None:
    apply_whitelist(conn, load_domains(tranco, top_n))
    rows = conn.execute('select ioc_type, whitelisted, count(*) from ioc '
                        'group by ioc_type, whitelisted order by ioc_type, whitelisted').fetchall()
    for t, w, n in rows:
        print(f'{t:7s} whitelisted={w}: {n}')

def cmd_enrich(conn, service: str, limit, types, online_only=False, max_age_h=None) -> None:
    key = os.environ['ABUSEIPDB_KEY' if service == 'abuseipdb' else 'VT_KEY']
    print(service, types or 'tất cả loại',
          run_enrichment(conn, service, key, limit, types, online_only, max_age_h))

def cmd_score(conn):
    from ioc import scoring
    print(scoring.compute_all(conn))

def cmd_export(conn):
    from ioc import export
    print({"rows": export.export_csv(conn, "out/iocs.csv")})

def cmd_misp(conn):
    from ioc import misp_export
    print(misp_export.export_misp(conn))

def main(argv=None):
    load_dotenv()
    p = argparse.ArgumentParser(prog='ioc')
    p.add_argument('command', choices=['collect', 'whitelist', 'enrich', 'score', 'export', 'misp', 'run', 'misp_push'])
    p.add_argument('--db', default='data/ioc.sqlite')
    p.add_argument('--days', type=int, default=1)
    p.add_argument('--tranco', default='data/tranco.csv')
    p.add_argument('--top-n', type=int, default=10000)
    p.add_argument('--service', choices=['abuseipdb', 'virustotal'], default='abuseipdb')
    p.add_argument('--limit', type=int)
    p.add_argument('--types', nargs='+', choices=['ip', 'domain', 'url', 'sha256'])
    p.add_argument('--online-only', action='store_true')
    p.add_argument('--max-age-h', type=float)
    a=p.parse_args(argv)
    os.makedirs(os.path.dirname(a.db) or '.', exist_ok=True)
    if a.command == 'run':
        from ioc.pipeline import run_all
        sys.exit(run_all())
    conn=connect(a.db)
    if a.command == 'collect':
        cmd_collect(conn, a.days)
    elif a.command == 'whitelist':
        cmd_whitelist(conn, a.tranco, a.top_n)
    elif a.command == 'enrich':
        cmd_enrich(conn, a.service, a.limit, a.types, a.online_only, a.max_age_h)
    elif a.command == "score":
        cmd_score(conn)
    elif a.command == 'export':
        cmd_export(conn)
    elif a.command == 'misp':
        cmd_misp(conn)
    elif a.command == 'misp_push':
        from ioc.misp_push import push
        print(push())
    
    

