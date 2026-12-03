import sqlite3

c = sqlite3.connect("data/ioc.sqlite")

print("== So IoC da cham theo loai va mo hinh ==")
q = """
select i.ioc_type, s.model, count(*), round(avg(s.s_base), 1),
    round(avg(s.score), 1), sum(s.expired)
from score s join ioc i on i.id = s.ioc_id
group by i.ioc_type, s.model order by i.ioc_type, s.model
"""

print("type model n avg_base avg_score expired")
for r in c.execute(q):
    print(*r)

print()
print("== 5 IoC diem cao nhat (poly) ==")
q = """
select i.ioc_type, substr(i.value,1,50), round(s.s_base,1), round(s.score,1)
from score s join ioc i on i.id = s.ioc_id
where s.model='poly' order by s.score desc limit 5
"""

for r in c.execute(q):
    print(*r)