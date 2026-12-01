import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

_SHA256 = re.compile(r'^[0-9a-f]{64}$')

def normalize_ip(raw: str):
    raw = raw.strip()
    if raw.count(':') == 1:
        raw = raw.split(':')[0]
    try:
        return ipaddress.ip_address(raw).compressed
    except ValueError:
        return None

def normalize_domain(raw: str):
    d = raw.strip().lower().rstrip('.')
    if not d or ' ' in d or '/' in d:
        return None
    try:
        return d.encode('idna').decode('ascii')
    except UnicodeError:
        return None

def normalize_url(raw: str):
    parts = urlsplit(raw.strip())
    if parts.scheme.lower() not in ('http', 'https', 'ftp') or not parts.netloc:
        return None
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, ''))

def normalize_sha256(raw: str):
    h = raw.strip().lower()
    return h if _SHA256.match(h) else None

_DISPATCH = {'ip': normalize_ip, 'domain': normalize_domain,
             'url': normalize_url, 'sha256': normalize_sha256}

def normalize(ioc_type: str, raw: str):
    return _DISPATCH[ioc_type](raw)