import json
import sqlite3

c = sqlite3.connect('data/ioc.sqlite')
print(c.execute("SELECT status, COUNT(*) FROM enrichment WHERE service = 'virustotal' GROUP BY status").fetchall())
row = c.execute("SELECT payload FROM enrichment WHERE service = 'virustotal' AND status = 'ok' LIMIT 1").fetchone()
if row:
    d = json.loads(row[0])
    print('khoá cấp cao nhất:', list(d.keys()))
    print('khoá của data:', list(d['data'].keys()))
    print('khoá của attributes (rút gọn):', list(d['data']['attributes'].keys())[:15])
    print('last_analysis_stats:', d['data']['attributes'].get('last_analysis_stats'))