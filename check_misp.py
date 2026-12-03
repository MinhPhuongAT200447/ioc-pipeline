from pymisp import MISPEvent

for t in ("ip", "domain", "url", "sha256"):
    e = MISPEvent()
    e.load_file(f"out/misp_{t}.json")
    n = len(e.attributes)
    ids = sum(1 for a in e.attributes if a.to_ids)
    print(f"{t:7s} thuoc tinh={n:5d}  to_ids={ids:5d}  info={e.info}")
    