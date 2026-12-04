import sqlite3
from collections import Counter

c = sqlite3.connect("data/ioc.sqlite")
snaps = [r[0] for r in c.execute(
    "select distinct snapshot_at from urlhaus_snapshot order by snapshot_at")]
print("Anh chup:", snaps)

state = {}
for s in snaps:
    state[s] = dict(c.execute(
        "select url, status from urlhaus_snapshot where snapshot_at=?", (s,)))
    print(s, Counter(state[s].values()))

for a, b in zip(snaps, snaps[1:]):
    print(f"\n== {a}  ->  {b} ==")
    cnt = Counter()
    for u, st in state[a].items():
        cnt[(st, state[b].get(u, "vang_mat"))] += 1
    for k, v in sorted(cnt.items()):
        print(k, v)