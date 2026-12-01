import csv
import ipaddress

PUBLIC_DNS = {'1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9'}

SHARED_HOSTING = {
    # lưu trữ mã, tệp, CDN
    'github.com', 'github.io', 'githubusercontent.com', 'gitlab.com',
    'cdn.discordapp.com', 'discordapp.com', 'drive.google.com',
    'storage.googleapis.com', 'dropbox.com', 'dropboxusercontent.com',
    'mediafire.com', 'onedrive.live.com', 'blogspot.com',
    # nền tảng đám mây, tên miền con tự do
    'herokuapp.com', 'netlify.app', 'pages.dev', 'workers.dev', 'r2.dev',
    'web.app', 'firebaseapp.com', 'supabase.co', 'trycloudflare.com',
    'azurewebsites.net', 'cloudapp.azure.com', 'cloudfront.net', 'amazonaws.com',
    'aliyuncs.com', 'wpenginepowered.com',
    # DNS động và dịch vụ cấp tên miền con
    'duckdns.org', 'ddns.net', 'nip.io', 'localto.net',
    'it.com', 'us.com', 'uk.net',
    'vercel.app', 'sslip.io', 'imgix.net', 'ibb.co', 'pixeldrain.com',
    'screenconnect.com', 'myqcloud.com', 'volces.com', 'bcebos.com',
    'dpdns.org', 'usercontent.google.com', 'secureserver.net', 'gb.net', 'cptz.wtf',
}

def load_domains(path: str, top_n: int = 10000) -> set:
    out = set()
    with open(path, newline='', encoding='utf-8') as f:
        for i, row in enumerate(csv.reader(f)):
            if i >= top_n:
                break
            out.add(row[1].strip().lower())

    return out

def host_in_list(host: str, listed: set, shared_hosting: set) -> bool:
    parts = host.split('.')
    for i in range(len(parts) - 1):
        suffix = '.'.join(parts[i:])
        if suffix in shared_hosting:
            return False
        if suffix in listed:
            return True
    return False

def ip_is_benign(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return (a.is_private or a.is_loopback or a.is_link_local
            or a.is_multicast or a.is_reserved or ip in PUBLIC_DNS)

def apply(conn, listed: set, shared_hosting=SHARED_HOSTING) -> None:
    for ioc_id, t, v in conn.execute('SELECT id, ioc_type, value FROM ioc').fetchall():
        flag = 0
        if t == 'ip' and ip_is_benign(v):
            flag = 1
        elif t == 'domain' and host_in_list(v, listed, shared_hosting):
            flag = 1
        elif t == 'url':
            host = v.split('/')[2].split(':')[0]
            if host_in_list(host, listed, shared_hosting):
                flag = 2
        conn.execute('update ioc set whitelisted = ? where id = ?', (flag, ioc_id))
    conn.commit()