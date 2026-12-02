import sqlite3
from ioc.db import SCHEMA, store
from ioc.enrich import pick_batch


def _row(t, v):
    return {'type': t, 'value': v, 'malware': None, 'source': 'threatfox', 'confidence': 0.75,
            'first_seen': '2026-12-01T00:00:00Z', 'last_seen': '2026-12-01T00:00:00Z'}


def test_abuseipdb_only_picks_ips_not_yet_enriched():
    conn = sqlite3.connect(':memory:')
    conn.executescript(SCHEMA)
    store(conn, [_row('ip', '93.184.216.34'), _row('url', 'http://x.example/a')])
    assert [r[1] for r in pick_batch(conn, 'abuseipdb', 10)] == ['ip']
    conn.execute("INSERT INTO enrichment VALUES (1, 'abuseipdb', strftime('%Y-%m-%dT%H:%M:%SZ','now'), 'ok', '{}')")
    assert pick_batch(conn, 'abuseipdb', 10) == []