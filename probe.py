import os
import requests
from dotenv import load_dotenv

load_dotenv()
key = os.environ['ABUSECH_KEY']

r = requests.post('https://threatfox-api.abuse.ch/api/v1/', timeout = 30,
                  headers={'Auth-Key': key},
                  json={'query': 'get_iocs', 'days':1})
j = r.json()

print("ThreatFox status:", r.status_code)
print("Khóa cao cấp nhất:", list(j.keys()))
data = j.get('data')
print('Kiểu của data:', type(data).__name__, '| số phần tử:', len(data) if data else 0)

if data:
    print('Khóa của một phần tử:', list(data[0].keys()))
    print('Các giá trị ioc_type gặp:', sorted({d.get('ioc_type') for d in data}))
    print('Ví dụ một phần tử:', {k: data[0][k] for k in list(data[0])[:6]})

u = requests.get(f'https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv', timeout=60)
print('\nURLhaus status:', u.status_code)
for line in u.text.splitlines()[:12]:
    print(line[:160])