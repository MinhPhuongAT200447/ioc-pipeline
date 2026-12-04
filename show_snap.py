import sqlite3

c = sqlite3.connect("data/ioc.sqlite")
print(c.execute("select sql from sqlite_master where name='urlhaus_snapshot'").fetchone()[0])
print()
print("So anh chup va so dong moi anh:")
for r in c.execute("select * from urlhaus_snapshot limit 3"):
    print(r)
print()
cols = [d[1] for d in c.execute("pragma table_info(urlhaus_snapshot)")]
print("cot:", cols)
for col in cols:
    if "time" in col or "date" in col or col.endswith("_at"):
        print(col, c.execute(f"select {col}, count(*) from urlhaus_snapshot group by {col}").fetchall()[:10])