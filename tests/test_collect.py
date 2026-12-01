from ioc.collect import parse_threatfox, parse_urlhaus, to_iso


def test_to_iso():
    assert to_iso('2026-12-01 05:37:12 UTC') == '2026-12-01T05:37:12Z'
    assert to_iso('2026-12-01 05:37:12') == '2026-12-01T05:37:12Z'
    assert to_iso(None) is None


def test_parse_threatfox_filters_types():
    payload = {'query_status': 'ok', 'data': [
        {'ioc': '203.0.113.5:443', 'ioc_type': 'ip:port', 'malware_printable': 'X',
         'confidence_level': 75, 'first_seen': '2026-12-01 01:00:00 UTC', 'last_seen': None},
        {'ioc': 'd41d8cd98f00b204e9800998ecf8427e', 'ioc_type': 'md5_hash',
         'first_seen': '2026-12-01 01:00:00 UTC'}]}
    rows = list(parse_threatfox(payload))
    assert len(rows) == 1
    assert rows[0]['value'] == '203.0.113.5' and rows[0]['confidence'] == 0.75
    assert rows[0]['last_seen'] == rows[0]['first_seen']


def test_parse_urlhaus_skips_comments():
    text = ('# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n'
            '"1","2026-12-01 05:37:12","http://203.0.113.5:8080/i","online",'
            '"2026-12-01 05:37:12","malware_download","Mozi","https://example.invalid/1","r"\n')
    rows = list(parse_urlhaus(text))
    assert len(rows) == 1 and rows[0]['status'] == 'online'