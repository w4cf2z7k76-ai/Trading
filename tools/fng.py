# Holt den Fear-&-Greed-Index (alternative.me, ganzer Verlauf) für Claudes Labor. Ergebnis: kurse/fng.json = [[zeit_ms, wert], ...]
import json, os, urllib.request
os.makedirs('kurse', exist_ok=True)
with urllib.request.urlopen(urllib.request.Request('https://api.alternative.me/fng/?limit=0&format=json', headers={'User-Agent': 'wellen-desk-labor'}), timeout=60) as r:
    d = json.loads(r.read())['data']
out = sorted([[int(x['timestamp']) * 1000, int(x['value'])] for x in d])
json.dump(out, open('kurse/fng.json', 'w')); print(len(out), 'Tage')
