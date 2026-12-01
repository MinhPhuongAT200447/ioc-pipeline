import collections
import sqlite3

c = sqlite3.connect('data/ioc.sqlite')
hosts = collections.Counter(
    v.split('/')[2].split(':')[0]
    for (v,) in c.execute("SELECT value FROM ioc WHERE ioc_type = 'url' AND whitelisted = 2"))
print('Top 20 tên miền của URL bị gắn cờ 2:')
for h, n in hosts.most_common(20):
    print(f'  {n:5d}  {h}')

print('\nDomain bị gắn cờ 1 (loại khỏi kết quả):')
for (v,) in c.execute("SELECT value FROM ioc WHERE ioc_type = 'domain' AND whitelisted = 1"):
    print(' ', v)