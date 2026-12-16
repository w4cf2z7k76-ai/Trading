# Holt öffentliche Kerzen (Binance-Marktdaten-Spiegel, ohne Schlüssel) für Tests in Claudes Simulations-Labor.
# Ergebnis: kurse/<SYMBOL>_<TF>.json = [[t,o,h,l,c,v,taker_kauf_v], ...] – wird als Artefakt hochgeladen, nicht ins Repo geschrieben.
import json, os, time, urllib.request
SYMS = (os.environ.get('SYMS') or 'BTCUSDT,ETHUSDT,SOLUSDT,XRPUSDT,BNBUSDT,DOGEUSDT').split(',')
ALL = {'5m': 5*60e3, '15m': 15*60e3, '1h': 36e5, '4h': 4*36e5, '1d': 864e5}
TFS = {k: v for k, v in ALL.items() if k in (os.environ.get('TFS') or '15m,1h,4h,1d').split(',')}
DAYS = int(os.environ.get('DAYS') or '540')
os.makedirs('kurse', exist_ok=True)
def get(url):
    for i in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'wellen-desk-labor'}), timeout=30) as r:
                return json.loads(r.read())
        except Exception as e:
            print('  Fehler', e, '– neuer Versuch'); time.sleep(2 + i * 3)
    raise SystemExit('Abbruch: ' + url)
now = int(time.time() * 1000)
for s in SYMS:
    for tf, ms in TFS.items():
        days = DAYS if os.environ.get('VOLL') or tf not in ('5m', '15m') else min(DAYS, 180)
        start, out = now - days * 864e5, []
        while start < now:
            d = get(f'https://data-api.binance.vision/api/v3/klines?symbol={s}&interval={tf}&startTime={int(start)}&limit=1000')
            if not d: break
            out += [[k[0], float(k[1]), float(k[2]), float(k[3]), float(k[4]), float(k[5]), float(k[9])] for k in d]  # + Taker-Kaufvolumen
            start = d[-1][0] + ms
            time.sleep(0.15)
        out = [k for k in out if k[0] + ms <= now]  # nur fertige Kerzen
        json.dump(out, open(f'kurse/{s}_{tf}.json', 'w'))
        print(s, tf, len(out), 'Kerzen')
