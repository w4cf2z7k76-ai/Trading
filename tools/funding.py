# Holt den Funding-Verlauf (Binance USDT-Futures, öffentliches Archiv data.binance.vision) für Claudes Labor.
# Ergebnis: kurse/<SYMBOL>_funding.json = [[zeit_ms, rate], ...]
import io, json, os, time, zipfile, urllib.request, datetime as D
SYMS = (os.environ.get('SYMS') or 'BTCUSDT,ETHUSDT').split(',')
os.makedirs('kurse', exist_ok=True)
start = D.date(2020, 12, 1); end = D.date.today().replace(day=1)
for s in SYMS:
    out = []; m = start
    while m < end:
        url = f'https://data.binance.vision/data/futures/um/monthly/fundingRate/{s}/{s}-fundingRate-{m:%Y-%m}.zip'
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                z = zipfile.ZipFile(io.BytesIO(r.read()))
                for line in z.read(z.namelist()[0]).decode().splitlines():
                    p = line.split(',')
                    if p and p[0].isdigit(): out.append([int(p[0]), float(p[2])])
        except Exception as e:
            print(s, m, 'fehlt', str(e)[:60])
        m = (m.replace(day=28) + D.timedelta(days=4)).replace(day=1); time.sleep(0.1)
    out.sort(); json.dump(out, open(f'kurse/{s}_funding.json', 'w')); print(s, len(out), 'Einträge')
