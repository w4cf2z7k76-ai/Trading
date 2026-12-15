# Holt öffentliche Aktien-/Index-Kerzen (Yahoo-Chart-Daten, ohne Schlüssel) für Claudes Simulations-Labor.
# Ergebnis: kurse/<SYMBOL>_<TF>.json = [[t,o,h,l,c,v,0], ...]  (kein Taker-Volumen bei Aktien)
import json, os, time, urllib.request, urllib.parse
SYMS = (os.environ.get('SYMS') or '^GSPC,^NDX,^GDAXI,AAPL,MSFT,NVDA').split(',')
TFS = [t for t in (os.environ.get('TFS') or '1h,1d').split(',') if t in ('1h', '1d')]
os.makedirs('kurse', exist_ok=True)
def get(url):
    for i in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'}), timeout=30) as r:
                return json.loads(r.read())
        except Exception as e:
            print('  Fehler', e, '– neuer Versuch'); time.sleep(3 + i * 5)
    return None
now = int(time.time() * 1000)
for s in SYMS:
    for tf in TFS:
        rng = '730d' if tf == '1h' else '15y'
        d = None
        for host in ('query1', 'query2'):
            d = get(f'https://{host}.finance.yahoo.com/v8/finance/chart/{urllib.parse.quote(s)}?interval={tf}&range={rng}&includePrePost=false')
            if d and d.get('chart', {}).get('result'): break
        try:
            r = d['chart']['result'][0]; q = r['indicators']['quote'][0]
        except Exception:
            print(s, tf, 'KEINE DATEN'); continue
        ms = 36e5 if tf == '1h' else 864e5
        out = []
        for i, t in enumerate(r.get('timestamp') or []):
            o, h, l, c, v = q['open'][i], q['high'][i], q['low'][i], q['close'][i], q['volume'][i]
            if None in (o, h, l, c): continue
            out.append([t * 1000, o, h, l, c, v or 0, 0])
        out = [k for k in out if k[0] + ms <= now]
        json.dump(out, open(f'kurse/{s.replace("^", "I_")}_{tf}.json', 'w'))
        print(s, tf, len(out), 'Kerzen')
        time.sleep(0.5)
