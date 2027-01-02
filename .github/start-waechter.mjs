// Start-Wächter: prüft nach jedem Hochladen, ob App und Server-Code noch laufen.
// Kaputt → letzte funktionierende Version zurückholen (App und Server getrennt).
// Aufruf: node start-waechter.mjs [--probe <commit>]   (--probe: nur prüfen und berichten, nichts ändern)
// Ende: 0 = gut, 1 = war kaputt, 2 = Prüfung selbst nicht möglich (dann wird nie etwas zurückgeholt)
import { execFileSync as run } from 'node:child_process';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import http from 'node:http';
const git = (...a) => run('git', a, { encoding: 'utf8', maxBuffer: 64e6 }).trim();
const file = (rev, f) => run('git', ['show', `${rev}:${f}`], { maxBuffer: 64e6 });
const probe = process.argv.includes('--probe') ? process.argv[process.argv.indexOf('--probe') + 1] : null;
const START = git('rev-parse', '--verify', (probe || 'HEAD') + '^{commit}'), tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wd-'));
// Syntax wie im Browser bzw. bei Cloudflare
const syntax = (code, ext) => { const p = path.join(tmp, 'c' + ext); fs.writeFileSync(p, code); try { run(process.execPath, ['--check', p], { stdio: 'pipe' }); return ''; } catch (e) { return String(e.stderr || e).split('\n').filter(l => /Error/.test(l))[0] || 'Syntaxfehler'; } };
function appSyntax(rev) {
  let h, sw; try { h = file(rev, 'index.html').toString(); sw = file(rev, 'sw.js').toString(); } catch (_) { return 'index.html oder sw.js fehlt'; }
  const js = [...h.matchAll(/<script(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/g)].filter(m => !/type="(?!text\/javascript|module)/.test(m[1]));
  if (!js.some(m => m[2].length > 1e5)) return 'Programmcode fehlt oder ist abgeschnitten';
  for (const m of js) { const e = syntax(m[2], /module/.test(m[1]) ? '.mjs' : '.cjs'); if (e) return 'index.html: ' + e; }
  const e = syntax(sw, '.cjs'); return e ? 'sw.js: ' + e : '';
}
function srvSyntax(rev) { let w; try { w = file(rev, 'worker.js').toString(); } catch (_) { return 'worker.js fehlt'; } if (!/export default/.test(w)) return 'worker.js ist abgeschnitten'; const e = syntax(w, '.mjs'); return e ? 'worker.js: ' + e : ''; }
// Echter Start im Browser: reagiert die untere Leiste? (ohne Internet, damit fremde Störungen nichts auslösen)
let chromium = null;
async function appStart(rev) {
  const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.json': 'application/json', '.png': 'image/png' };
  const srv = http.createServer((q, r) => { const f = decodeURIComponent(q.url.split(/[?#]/)[0]).slice(1) || 'index.html'; try { const b = file(rev, f); r.writeHead(200, { 'Content-Type': types[path.extname(f)] || 'application/octet-stream' }); r.end(b); } catch (_) { r.writeHead(404); r.end(); } });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const base = `http://127.0.0.1:${srv.address().port}/`;
  const b = await chromium.launch(process.env.WD_CHROME ? { executablePath: process.env.WD_CHROME } : { channel: 'chrome' });
  try {
    const c = await b.newContext({ viewport: { width: 393, height: 852 }, serviceWorkers: 'block' }); await c.addInitScript(() => { try { localStorage.setItem('wdesk_seen', '1'); } catch (_) {} });
    await c.route('**/*', r => r.request().url().startsWith(base) ? r.continue() : r.abort());
    const g = await c.newPage(), errs = []; g.on('pageerror', e => errs.push(String(e).slice(0, 160)));
    await g.goto(base, { waitUntil: 'domcontentloaded' });
    for (const t of ['fut', 'bots', 'chart']) {
      const ok = await g.waitForFunction(t => { document.querySelectorAll('.modal.open').forEach(m => m.classList.remove('open')); const x = document.querySelector(`#tabbar [data-tab="${t}"]`); if (!x) return false; x.click(); return x.classList.contains('on'); }, t, { timeout: 20000, polling: 500 }).then(() => true, () => false);
      if (!ok) return `App startet nicht („${t}“ reagiert nicht)${errs.length ? ': ' + errs[0] : ''}`;
    }
    return '';
  } finally { await b.close(); srv.close(); }
}
const infra = e => { console.log('⚠️ Prüfung nicht möglich, nichts geändert: ' + (e && e.message || e)); process.exit(2); };
const older = f => git('log', '--format=%H', '-n', '25', START, '--', ...f).split('\n').filter(h => h && h !== START);
try {
  let app = appSyntax(START), srv = srvSyntax(START), appGood = null, srvGood = null, br = true;
  try { ({ chromium } = await import('playwright-core')); } catch (_) { br = false; }
  if (!app) {
    if (!br) infra('Browser-Baustein fehlt');
    app = await appStart(START); if (app) app = await appStart(START); // zweimal, damit ein Zufall nichts auslöst
  }
  console.log('App:    ' + (app ? '❌ ' + app : '✅ startet')); console.log('Server: ' + (srv ? '❌ ' + srv : '✅ lesbar'));
  if (!app && !srv) process.exit(0);
  if (app) { for (const h of older(['index.html', 'sw.js'])) { if (appSyntax(h)) continue; if (br && await appStart(h)) continue; appGood = h; break; } if (!appGood) infra('keine funktionierende App-Version gefunden'); }
  if (srv) { srvGood = older(['worker.js']).find(h => !srvSyntax(h)); if (!srvGood) infra('keine lesbare Server-Version gefunden'); }
  const was = [appGood && `App aus ${appGood.slice(0, 7)}`, srvGood && `Server aus ${srvGood.slice(0, 7)}`].filter(Boolean).join(', ');
  if (probe) { console.log('Probe – würde zurückholen: ' + was); process.exit(1); }
  if (appGood) {
    const num = t => +(/wellen-desk-v(\d+)/.exec(t) || [])[1] || 0; let cur = 0; try { cur = num(file(START, 'sw.js').toString()); } catch (_) {}
    const sw = file(appGood, 'sw.js').toString(); fs.writeFileSync('index.html', file(appGood, 'index.html')); fs.writeFileSync('sw.js', sw.replace(/wellen-desk-v\d+/, 'wellen-desk-v' + (Math.max(cur, num(sw)) + 1)));
  }
  if (srvGood) fs.writeFileSync('worker.js', file(srvGood, 'worker.js'));
  git('add', 'index.html', 'sw.js', 'worker.js'); if (!git('diff', '--cached', '--name-only')) infra('nichts zurückzuholen');
  git('-c', 'user.name=start-waechter', '-c', 'user.email=41898282+github-actions[bot]@users.noreply.github.com', 'commit', '-m', `Start-Wächter: kaputte Version zurückgenommen (${was})`, '-m', `Grund in ${START.slice(0, 7)}: ${[app, srv].filter(Boolean).join(' | ')}`);
  // Kam inzwischen nur ein Daten-Update (Kalender …)? Dann darauf aufsetzen. Neuer Programmcode löst selbst einen neuen Lauf aus.
  for (let i = 0; ; i++) {
    try { git('push', 'origin', 'HEAD:main'); break; } catch (e) {
      git('fetch', 'origin', 'main'); if (i > 3 || git('diff', '--name-only', START, 'origin/main', '--', 'index.html', 'sw.js', 'worker.js')) infra('main wurde inzwischen geändert – der nächste Lauf prüft neu');
      git('-c', 'user.name=start-waechter', '-c', 'user.email=41898282+github-actions[bot]@users.noreply.github.com', 'rebase', 'origin/main');
    }
  }
  console.log('↩️ Zurückgeholt: ' + was); process.exit(1); // rot, damit GitHub eine Mail schickt
} catch (e) { infra(e); }
