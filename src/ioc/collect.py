import csv
import io
import os

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .normalize import normalize

THREATFOX_URL = 'https://threatfox-api.abuse.ch/api/v1/'
URLHAUS_URL = 'https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv'
TF_TYPES = {'ip:port': 'ip', 'domain': 'domain', 'url': 'url', 'sha256_hash': 'sha256'}
URLHAUS_COLS = ['id', 'dateadded', 'url', 'url_status', 'last_online', 
                'threat', 'tags', 'urlhaus_link', 'reporter']

def make_session() -> requests.Session:
    s = requests.Session()
    retry = Retry(total=3, connect=3, read=3, backoff_factor=2,
                  status_forcelist=(429, 502, 503, 504),
                  allowed_methods=frozenset(['GET', 'POST']),
                  respect_retry_after_header=True)
    s.mount('https://', HTTPAdapter(max_retries=retry))
    return s

def to_iso(ts):
    if not ts:
        return None
    s=ts.strip().replace(' UTC', '').replace(' ', 'T')
    return s if s.endswith('Z') else s + 'Z'

def parse_threatfox(payload: dict):
    if payload.get('query_status') != 'ok':
        raise RuntimeError(f"ThreatFox trả về: {payload.get('query_status')}")
    for it in payload.get('data') or []:
        t = TF_TYPES.get(it.get('ioc_type'))
        v = normalize(t, it['ioc']) if t else None
        if not v:
            continue
        first = to_iso(it.get('first_seen'))
        yield {'type': t, 'value': v, 'source': 'threatfox',
               'malware': it.get('malware_printable') or it.get('malware'),
               'confidence': (it.get('confidence_level') or 0) / 100,
               'first_seen': first,
               'last_seen': to_iso(it.get('last_seen')) or first}

def parse_urlhaus(text: str):
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith('#')]
    for row in csv.DictReader(io.StringIO('\n'.join(lines)), fieldnames=URLHAUS_COLS):
        v = normalize('url', row['url'] or '')
        if not v:
            continue
        ts = to_iso(row['dateadded'])
        yield {'type': 'url', 'value': v, 'source': 'urlhaus',
               'malware': row['threat'] or None, 'confidence': None,
               'first_seen': ts, 'last_seen': ts, 'status': row['url_status']}


def fetch_threatfox(session, days: int = 1):
    r = session.post(THREATFOX_URL, timeout=(30, 60),
                     headers={'Auth-Key': os.environ['ABUSECH_KEY']},
                     json={'query': 'get_iocs', 'days': days})

    r.raise_for_status()
    return list(parse_threatfox(r.json()))

def fetch_urlhaus(session):
    r = session.get(URLHAUS_URL.format(key=os.environ['ABUSECH_KEY']), timeout=(30, 90))
    r.raise_for_status()
    return list(parse_urlhaus(r.text))