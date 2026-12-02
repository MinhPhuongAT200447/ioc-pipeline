import json
import sqlite3

c = sqlite3.connect('data/ioc.sqlite')
rows = [json.loads(p)['data'] for (p,) in
        c.execute("SELECT payload FROM enrichment WHERE service = 'abuseipdb' AND status = 'ok'")]
zero = [d for d in rows if d['abuseConfidenceScore'] == 0]
print('IP điểm 0:', len(zero))
print('  trong đó totalReports = 0:', sum(d['totalReports'] == 0 for d in zero))
print('  trong đó totalReports >= 1:', sum(d['totalReports'] >= 1 for d in zero))