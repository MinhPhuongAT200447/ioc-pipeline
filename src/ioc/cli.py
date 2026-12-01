import argparse
import os
from collections import Counter
from datetime import datetime, timezone

from dotenv import load_dotenv

from .collect import fetch_threatfox, fetch_urlhaus, make_session
from .db import connect, snapshot_urlhaus, store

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

def main(argv=None):
    load_dotenv()
    p = argparse.ArgumentParser(prog='ioc')
    p.add_argument('command', choices=['collect'])
    p.add_argument('--db', default='data/ioc.sqlite')
    p.add_argument('--days', type=int, default=1)
    a=p.parse_args(argv)
    os.makedirs(os.path.dirname(a.db) or '.', exist_ok=True)
    conn=connect(a.db)
    if a.command == 'collect':
        cmd_collect(conn, a.days)