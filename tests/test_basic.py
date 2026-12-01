import sqlite3
from ioc.db import SCHEMA, store
from ioc.normalize import normalize

def test_ip_with_port():
    assert normalize('ip', '1.2.3.4:443') == '1.2.3.4'

def test_domain():
    assert normalize('domain', 'Example.COM.') == 'example.com'

def test_url_keeps_path_case():
    assert normalize('url', 'HTTP://Evil.COM/Path/A.exe') == 'http://evil.com/Path/A.exe'

def test_bad_sha256():
    assert normalize('sha256', 'abc') is None

def test_store_is_idempotent():
    conn = sqlite3.connect(':memory:')
    conn.executescript(SCHEMA)
    row = {'type':'ip',
           'value': '1.2.3.4',
           'malware': 'x',
           'source': 'threatfox',
           'confidence': 0.9,
           'first_seen': '2026-11-30T00:00:00Z',
           'last_seen': '2026-11-30T00:00:00Z'
           }
    store(conn, [row])
    store(conn, [row])
    assert conn.execute('select count(*) from ioc').fetchone()[0] == 1