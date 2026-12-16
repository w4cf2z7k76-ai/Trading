# Holt Marktwerte (CoinMetrics Community, frei) für USDT-Dominanz-Ersatz: kurse/mcap.json = {asset: [[zeit_ms, marktwert_usd], ...]}
import json, os, urllib.request, datetime as D
os.makedirs('kurse', exist_ok=True)
A = 'usdt,usdc,btc,eth,bnb,xrp,sol,ada,doge,trx,avax,link,dot,ltc,bch,matic,ton,shib'
out = {}
url = f'https://community-api.coinmetrics.io/v4/timeseries/asset-metrics?assets={A}&metrics=CapMrktCurUSD&frequency=1d&start_time=2019-01-01&page_size=10000'
while url:
    with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'wellen-desk-labor'}), timeout=60) as r:
        d = json.loads(r.read())
    for x in d.get('data', []):
        if x.get('CapMrktCurUSD'):
            t = int(D.datetime.strptime(x['time'][:10], '%Y-%m-%d').replace(tzinfo=D.timezone.utc).timestamp() * 1000)
            out.setdefault(x['asset'], []).append([t, float(x['CapMrktCurUSD'])])
    url = d.get('next_page_url')
json.dump(out, open('kurse/mcap.json', 'w')); print({k: len(v) for k, v in out.items()})
