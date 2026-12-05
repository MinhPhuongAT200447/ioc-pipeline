import base64
import json
import time
from datetime import datetime, timedelta, timezone

import requests

FMT = '%Y-%m-%dT%H:%M:%SZ'
DAILY_LIMIT = {'virustotal': 500, 'abuseipdb': 1000}
SERVICE_TYPES = {'virustotal': ('ip', 'domain', 'url', 'sha256'), 'abuseipdb': ('ip',)}
VT_PATH = {'ip': 'ip_addresses', 'domain': 'domains', 'url': 'urls', 'sha256': 'files'}

class TokenBucket:
    def __init__(self, capacity: float, refill_per_sec: float):
        self.capacity, self.rate = capacity, refill_per_sec
        self.tokens, self.t = capacity, time.monotonic()

    def acquire(self) -> None:
        while True:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.t) * self.rate)
            self.t = now
            if self.tokens >= 1:
                self.tokens -= 1
                return
            time.sleep((1-self.tokens) / self.rate)

BUCKETS = {'virustotal': TokenBucket(1, 1 / 15),
            'abuseipdb': TokenBucket(1, 1.0)}

def _get(session, url, bucket, headers, params=None, retries=3):
    for _ in range(retries):
        bucket.acquire()
        r = session.get(url, headers=headers, params=params, timeout=(30, 60))
        if r.status_code == 429:
            time.sleep(int(r.headers.get('Retry-After', 60)))
            continue
        return r
    return None

def lookup(session, service, key, ioc_type, value):
    if service == 'abuseipdb':
        return _get(session, 'https://api.abuseipdb.com/api/v2/check', BUCKETS[service], 
                    {'Key': key, 'Accept': 'application/json'},
                    params={'ipAddress': value, 'maxAgeInDays': 90})
    ident = value
    if ioc_type == 'url':
        ident = base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')
    return _get(session, f'https://www.virustotal.com/api/v3/{VT_PATH[ioc_type]}/{ident}',
                BUCKETS[service], {'x-apikey': key})

def save(conn, ioc_id, service, resp):
    ok = resp is not None and resp.status_code == 200
    status = 'ok' if ok else ('not_found' if resp is not None and resp.status_code == 404 else 'error')
    conn.execute('insert or replace into enrichment values (?,?,?,?,?)',
                (ioc_id, service, datetime.now(timezone.utc).strftime(FMT), status,
                json.dumps(resp.json()) if ok else None))
    conn.commit()
    return status

def budget_left(conn, service):
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime(FMT)
    used = conn.execute('select count(*) from enrichment where service = ? and fetched_at >= ?',
                        (service, since)).fetchone()[0]
    return max(0, DAILY_LIMIT[service] - used)

def pick_batch(conn, service, limit, types=None, online_only=False, max_age_h=None):
    allowed = SERVICE_TYPES[service]
    types = tuple(t for t in (types or allowed) if t in allowed)
    marks = ','.join('?' * len(types))
    return conn.execute(f'''
        SELECT i.id, i.ioc_type, i.value
        FROM ioc i
        LEFT JOIN enrichment e ON e.ioc_id = i.id AND e.service = ?
        JOIN ioc_source s ON s.ioc_id = i.id
        WHERE i.whitelisted != 1 AND i.ioc_type IN ({marks})
          AND (e.ioc_id IS NULL OR e.status = 'error'
               OR julianday('now') - julianday(e.fetched_at) >
                  CASE i.ioc_type WHEN 'ip' THEN 1.0 WHEN 'domain' THEN 3.0
                                  WHEN 'url' THEN 1.0 ELSE 30.0 END)
          AND (? = 0 OR i.ioc_type != 'url' OR i.value IN (
                 SELECT url FROM urlhaus_snapshot
                 WHERE snapshot_at = (SELECT MAX(snapshot_at) FROM urlhaus_snapshot)
                   AND status = 'online'))
        GROUP BY i.id
        HAVING ? IS NULL
               OR (julianday('now') - julianday(MIN(s.first_seen))) * 24 <= ?
        ORDER BY (e.ioc_id IS NOT NULL),
                 ABS(COALESCE(MAX(s.confidence), 0.5) - 0.5),
                 RANDOM()
        LIMIT ?''',
        (service, *types, int(online_only), max_age_h, max_age_h, limit)).fetchall()


def run_enrichment(conn, service, key, limit=None, types=None,
                   online_only=False, max_age_h=None):
    n = budget_left(conn, service)
    if limit:
        n = min(n, limit)
    counts = {'ok': 0, 'not_found': 0, 'error': 0}
    session = requests.Session()
    for ioc_id, t, v in pick_batch(conn, service, n, types, online_only, max_age_h):
        resp = lookup(session, service, key, t, v)
        counts[save(conn, ioc_id, service, resp)] += 1
        if resp is not None and resp.headers.get('X-RateLimit-Remaining') == '0':
            break
    return counts
    