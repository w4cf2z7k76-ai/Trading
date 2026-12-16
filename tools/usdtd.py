# Holt den USDT-Umlauf (DefiLlama, frei) für einen USDT-Dominanz-Ersatz: kurse/usdt.json = [[zeit_ms, umlauf_usd], ...]
import json, os, urllib.request
os.makedirs('kurse', exist_ok=True)
u = 'https://stablecoins.llama.fi/stablecoincharts/all?stablecoin=1'
with urllib.request.urlopen(urllib.request.Request(u, headers={'User-Agent': 'wellen-desk-labor'}), timeout=60) as r:
    d = json.loads(r.read())
out = sorted([[int(x['date']) * 1000, float(x['totalCirculating']['peggedUSD'])] for x in d if x.get('totalCirculating', {}).get('peggedUSD')])
json.dump(out, open('kurse/usdt.json', 'w')); print(len(out), 'Tage', out[0], out[-1])
