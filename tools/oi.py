# Holt Open Interest + Long/Short-Verhältnisse (Binance USDT-Futures, Archiv data.binance.vision, "metrics")
# nur für die Tage in tools/oi_tage.json. Ergebnis: kurse/<SYMBOL>_oi.json = [[zeit_ms, oi, oi_wert, top_ls_konten, top_ls_pos, ls_konten, taker_ls], ...] (alle 4 h)
import io, json, os, zipfile, urllib.request, datetime as D
from concurrent.futures import ThreadPoolExecutor
T = json.load(open('tools/oi_tage.json')); os.makedirs('kurse', exist_ok=True)
import urllib.error
def hole(a, n=0):
    s, d = a
    url = f'https://data.binance.vision/data/futures/um/daily/metrics/{s}/{s}-metrics-{d}.zip'
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            z = zipfile.ZipFile(io.BytesIO(r.read())); rows = []
            for line in z.read(z.namelist()[0]).decode().splitlines()[1:]:
                p = line.split(',')
                t = D.datetime.strptime(p[0], '%Y-%m-%d %H:%M:%S').replace(tzinfo=D.timezone.utc)
                if t.minute == 0:
                    rows.append([int(t.timestamp() * 1000)] + [float('%.6g' % float(x)) if x else None for x in p[2:8]])
            return s, rows
    except urllib.error.HTTPError:
        return s, []
    except Exception:
        return hole(a, n + 1) if n < 3 else (s, [])
jobs = [(s, d) for s, ds in T.items() for d in ds]
R = {}
with ThreadPoolExecutor(64) as ex:
    for s, rows in ex.map(hole, jobs): R.setdefault(s, []).extend(rows)
for s, rows in R.items():
    rows.sort(); json.dump(rows, open(f'kurse/{s}_oi.json', 'w'), separators=(',', ':')); print(s, len(rows))
