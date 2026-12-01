from ioc.whitelist import host_in_list, ip_is_benign

LISTED = {'google.com', 'github.io'}

def test_subdomain_of_listed():
    assert host_in_list('mail.google.com', LISTED, set())

def test_shared_hosting_is_not_inferred_benign():
    assert not host_in_list('evil.github.io', LISTED, {'github.io'})

def test_ip_rules():
    assert ip_is_benign('10.0.0.1') and ip_is_benign('8.8.8.8')
    assert not ip_is_benign('93.184.216.34')

def test_dynamic_dns_not_benign():
    assert not host_in_list('evil.duckdns.org', {'duckdns.org'}, {'duckdns.org'})