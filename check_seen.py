import sqlite3

c = sqlite3.connect("data/ioc.sqlite")
q = """
SELECT i.ioc_type, s.source, COUNT(*)
FROM ioc_source s JOIN ioc i ON i.id = s.ioc_id
WHERE s.last_seen < s.first_seen
GROUP BY i.ioc_type, s.source
"""
print("type source so_ban_ghi_last<first")
for r in c.execute(q):
    print(*r)

print()
q = """
SELECT i.ioc_type, s.source, s.first_seen, s.last_seen
FROM ioc_source s JOIN ioc i ON i.id = s.ioc_id
WHERE s.last_seen < s.first_seen LIMIT 5
"""
for r in c.execute(q):
    print(*r)