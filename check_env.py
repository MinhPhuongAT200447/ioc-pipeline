import os
import requests
from dotenv import load_dotenv

load_dotenv()

def check(name, call):
    try:
        r=call()
        print(f'{name}: HTTP {r.status_code}')
    except KeyError as e:
        print(f'{name}: thieu bien {e} trong .env')
    except requests.RequestException as e:
        print(f'{name}: Loi mang ({type(e).__name__})')

check('AbuseIPDB', lambda: requests.get(
    'https://api.abuseipdb.com/api/v2/check', timeout=30,
    headers={'key': os.environ['ABUSEIPDB_KEY'], 'Accept': 'application/json'},
    params={'ipAddress': '8.8.8.8', 'maxAgeInDays': 30}
))

check('VirusTotal', lambda: requests.get(
    'https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8', timeout=30,
    headers={'x-apikey': os.environ['VT_KEY']}))

check('ThreatFox', lambda: requests.post(
    'https://threatfox-api.abuse.ch/api/v1/', timeout=30,
    headers={'Auth-Key': os.environ['ABUSECH_KEY']},
    json={'query': 'get_iocs', 'days': 1}))