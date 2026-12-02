import sqlite3

c = sqlite3.connect("data/ioc.sqlite")
for (sql,) in c.execute(
    "select sql from sqlite_master where type='table' and name in "
    "('ioc','ioc_source','enrichment','score')"
):
    print(sql)
    print()