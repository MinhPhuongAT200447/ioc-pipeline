import json
import sqlite3

c = sqlite3.connect('data/ioc.sqlite')
print(c.execute("SELECT status, COUNT(*) FROM enrichment WHERE service = 'abuseipdb' GROUP BY status").fetchall())
row = c.execute("SELECT payload FROM enrichment WHERE service = 'abuseipdb' AND status = 'ok' LIMIT 1").fetchone()
if row:
    d = json.loads(row[0])
    print('khoá cấp cao nhất:', list(d.keys()))
    print('khoá trong data:', list(d['data'].keys()))
    print('abuseConfidenceScore của vài IP:',
          [json.loads(p)['data']['abuseConfidenceScore']
           for (p,) in c.execute("SELECT payload FROM enrichment WHERE status = 'ok' LIMIT 10")])