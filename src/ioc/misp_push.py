"""Day cac Event MISP (out/misp_*.json) len MISP; thay Event cung uuid neu da co."""
import glob
import os

from pymisp import MISPEvent, PyMISP


def push(outdir="out"):
    url, key = os.environ["MISP_URL"], os.environ["MISP_KEY"]
    verify = os.environ.get("MISP_VERIFY", "0") == "1"
    misp = PyMISP(url, key, ssl=verify)
    result = {}
    for path in sorted(glob.glob(os.path.join(outdir, "misp_*.json"))):
        name = os.path.basename(path)[len("misp_"):-len(".json")]   # ip, domain, url, sha256
        prefix = f"IoC pipeline - {name}"
        # diem so doi moi ngay: xoa moi Event cu cua loai nay roi them ban moi
        deleted = 0
        for old in misp.search(controller="events", eventinfo=f"{prefix}%", pythonify=True):
            if old.info.startswith(prefix):
                misp.delete_event(old)
                deleted += 1
        ev = MISPEvent()
        ev.load_file(path)
        res = misp.add_event(ev, pythonify=True)
        if isinstance(res, MISPEvent):
            result[name] = {"attributes": len(res.attributes), "deleted_old": deleted}
        else:
            result[name] = f"LOI: {str(res)[:200]}"
    return result