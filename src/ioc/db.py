import sqlite3

SCHEMA = """
create table if not exists ioc (
    id integer primary key,
    ioc_type text not null check (ioc_type in ('ip', 'domain', 'url', 'sha256')),
    value text not null,
    malware text,
    whitelisted integer not null default 0,
    unique (ioc_type, value)
);

create table if not exists ioc_source(
    ioc_id integer not null references ioc(id),
    source text not null,
    confidence real,
    first_seen text not null,
    last_seen text not null,
    primary key (ioc_id, source)
);

create table if not exists enrichment (
    ioc_id integer not null references ioc (id),
    service text not null,
    fetched_at text not null,
    status text not null,
    payload text,
    primary key(ioc_id, service)
);

create table if not exists score (
    ioc_id integer not null references ioc(id),
    model text not null,
    s_base real not null,
    score real not null,
    expired integer not null,
    computed_at text not null,
    primary key(ioc_id, model)
);

create table if not exists run_log (
    id integer primary key,
    started_at text not null,
    stage text not null,
    n_in integer,
    n_out integer,
    note text
);

create table if not exists urlhaus_snapshot (
    url text not null,
    snapshot_at text not null,
    status text not null,
    primary key (url, snapshot_at)
);
"""

def connect(path: str = 'data/ioc.sqlite') -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn

def store(conn, rows) -> int:
    n = 0
    for r in rows:
        conn.execute(
            'insert into ioc (ioc_type, value, malware) values (?,?,?) '
            'on conflict (ioc_type, value) do update '
            'set malware = coalesce(ioc.malware, excluded.malware)',
            (r['type'], r['value'], r['malware'])
        )
        ioc_id = conn.execute(
            'select id from ioc where ioc_type = ? and value = ?',
            (r['type'], r['value'])
        ).fetchone()[0]
        conn.execute(
            'insert into ioc_source (ioc_id, source, confidence, first_seen, last_seen) '
            'values (?,?,?,?,?) '
            'on conflict (ioc_id, source) do update set '
            'last_seen = MAX(ioc_source.last_seen, excluded.last_seen), '
            'confidence = coalesce(excluded.confidence, ioc_source.confidence)',
            (ioc_id, r['source'], r['confidence'], r['first_seen'], r['last_seen'])
        )
        n+=1
    conn.commit()
    return n

from datetime import datetime, timezone
def snapshot_urlhaus(conn, rows):
    taken = datetime.now(timezone.utc).isoformat()
    conn.executemany(
        'insert or ignore into urlhaus_snapshot (url, snapshot_at, status) values (?,?,?)',
        [(r['value'], taken, r['status']) for r in rows
         if r.get('status') in ('online', 'offline')]
    )

    conn.commit()