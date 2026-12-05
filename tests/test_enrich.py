import pytest
from ioc import enrich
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

class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.slept = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.slept += s
        self.now += s


@pytest.fixture
def clock(monkeypatch):
    c = FakeClock()
    monkeypatch.setattr(enrich.time, "monotonic", c.monotonic)
    monkeypatch.setattr(enrich.time, "sleep", c.sleep)
    return c


def test_token_bucket_first_call_is_immediate(clock):
    b = enrich.TokenBucket(1, 1 / 15)
    b.acquire()
    assert clock.slept == 0


def test_token_bucket_spaces_calls_by_15_seconds(clock):
    b = enrich.TokenBucket(1, 1 / 15)   # cấu hình của VirusTotal: 4 yêu cầu/phút
    b.acquire()
    b.acquire()
    assert clock.slept == pytest.approx(15, abs=0.01)