// Wellen-Desk Server (Cloudflare Worker)
// Verbindet deine App sicher mit Bybit. Die API-Schlüssel liegen NUR hier (als verschlüsselte Secrets),
// nie auf dem Handy. Auszahlungen sind technisch ausgeschlossen (nur freigegebene Pfade).
//
// Benötigte Einstellungen in Cloudflare (Settings → Variables and Secrets):
//   APP_PASSWORD       (Secret)  dein App-Passwort für den Live-Zugang
//   TOKEN_SECRET       (Secret)  langer Zufallstext (erzeugt die App für dich)
//   BYBIT_DEMO_KEY     (Secret)  API-Key aus dem Bybit-Demo-Handel
//   BYBIT_DEMO_SECRET  (Secret)  API-Secret aus dem Bybit-Demo-Handel
//   BYBIT_KEY          (Secret)  echter API-Key (erst später)
//   BYBIT_SECRET       (Secret)  echtes API-Secret (erst später)
//   ANTHROPIC_API_KEY  (Secret)  für die Claude-Analyse in der App (console.anthropic.com)
//   ALLOWED_ORIGIN     (Text)    https://w4cf2z7k76-ai.github.io

const VERSION = '4.71';
const LTF = { '15m': '5m', '1h': '15m', '4h': '1h', '1D': '4h' }; // feiner Einstieg: kleinere Zeiteinheit
const HOSTS = { demo: 'https://api-demo.bybit.com', live: 'https://api.bybit.com' };
const RECV = '10000';

// Nur diese Bybit-Funktionen sind erlaubt – KEINE Auszahlungen, KEINE Überweisungen.
const ALLOW = {
  'GET /v5/account/wallet-balance': 1,
  'GET /v5/account/info': 1,
  'GET /v5/position/list': 1,
  'GET /v5/order/realtime': 1,
  'GET /v5/order/history': 1,
  'GET /v5/execution/list': 1,
  'GET /v5/position/closed-pnl': 1,
  'GET /v5/market/instruments-info': 1,
  'GET /v5/market/tickers': 1,
  'GET /v5/user/query-api': 1,
  // Nur Lesen: Orders laufen ausschließlich über /bx/hand (dort greifen Schlösser + Live-Grenzen)
};

const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
async function hmac(secret, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
function safeEq(a, b) { // Vergleich ohne Zeit-Leck
  a = String(a || ''); b = String(b || '');
  let d = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return d === 0;
}
function cors(env, req) {
  const o = req.headers.get('Origin') || '';
  const allowed = (env.ALLOWED_ORIGIN || '').split(',').map(s => s.trim()).filter(Boolean);
  const ok = allowed.includes(o) || o.startsWith('http://localhost') || o.startsWith('http://127.0.0.1');
  return {
    'Access-Control-Allow-Origin': ok ? o : (allowed[0] || 'null'),
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}
const json = (h, obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { ...h, 'Content-Type': 'application/json' } });

async function makeToken(env, hours) {
  const exp = Date.now() + hours * 3600e3;
  const body = `v1.${exp}`;
  return `${body}.${await hmac(env.TOKEN_SECRET, body)}`;
}
async function checkToken(env, tok) {
  if (!tok || !env.TOKEN_SECRET) return false;
  const p = tok.split('.');
  if (p.length !== 3 || p[0] !== 'v1') return false;
  const exp = +p[1];
  if (!(exp > Date.now())) return false;
  return safeEq(p[2], await hmac(env.TOKEN_SECRET, `${p[0]}.${p[1]}`));
}


// ================= Web-Push (RFC 8291 aes128gcm + VAPID) =================
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const ub64u = s => { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const cat = (...a) => { const n = a.reduce((s, x) => s + x.length, 0), o = new Uint8Array(n); let i = 0; a.forEach(x => { o.set(x, i); i += x.length; }); return o; };
async function hmacRaw(key, data) { const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return new Uint8Array(await crypto.subtle.sign('HMAC', k, data)); }
function vapidJwk(env) { try { const j = JSON.parse(env.VAPID_JWK || ''); return j && j.d && j.x && j.y ? j : null; } catch (_) { return null; } }
const vapidPub = j => cat(new Uint8Array([4]), ub64u(j.x), ub64u(j.y));
async function vapidAuth(env, endpoint) {
  const j = vapidJwk(env), aud = new URL(endpoint).origin;
  const hdr = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const pl = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: 'mailto:wellen-desk@users.noreply.github.com' })));
  const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: j.x, y: j.y, d: j.d, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(hdr + '.' + pl));
  return `vapid t=${hdr}.${pl}.${b64u(sig)}, k=${b64u(vapidPub(j))}`;
}
async function encryptPush(sub, payload) {
  const ua = ub64u(sub.keys.p256dh), auth = ub64u(sub.keys.auth);
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, kp.privateKey, 256));
  const prkKey = await hmacRaw(auth, ecdh);
  const ikm = (await hmacRaw(prkKey, cat(enc.encode('WebPush: info\0'), ua, asPub, new Uint8Array([1])))).slice(0, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmacRaw(salt, ikm);
  const cek = (await hmacRaw(prk, cat(enc.encode('Content-Encoding: aes128gcm\0'), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmacRaw(prk, cat(enc.encode('Content-Encoding: nonce\0'), new Uint8Array([1])))).slice(0, 12);
  const k = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, k, cat(enc.encode(payload), new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]);
  return cat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}
async function sendPush(env, sub, msg) {
  const body = await encryptPush(sub, JSON.stringify(msg));
  const r = await fetch(sub.endpoint, { method: 'POST', body, headers: { 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'high', Authorization: await vapidAuth(env, sub.endpoint) } });
  let txt = ''; try { txt = (await r.text()).slice(0, 160); } catch (_) {}
  return { status: r.status, txt };
}
// 💾 KV nicht beschreibbar (Limit/Störung): vor neuen Trades prüfen, ob der Server noch speichern kann – sonst würde er neue Positionen vergessen
let KVW = 0, KVFULL_PUSH = 0;
// 🧠 App-Stand (snap) ist groß → nur einmal laden und an alle Leser verteilen (20 s), beim Schreiben verwerfen
let SNAPC = null, SNAPON = false; // geteilt nur innerhalb der minütlichen Server-Läufe
function snapGet(env) { const K = env.__KV0 || env.WDESK, now = Date.now(); if (!SNAPON) return K.get('snap', 'json').catch(() => null); if (SNAPC && SNAPC.K === K && now - SNAPC.t < 20e3) return SNAPC.p; const p = K.get('snap', 'json').catch(() => null); SNAPC = { K, t: now, p }; return p; }
function kvWrap(env) { const K = env && env.WDESK; if (!K || K.__g) return; try { const put = K.put.bind(K); K.put = async (...a) => { KVW++; if (a[0] === 'snap') SNAPC = null; try { return await put(...a); } catch (e) { if (/limit exceeded/i.test(e && e.message)) kvFullNote(env); throw e; } }; K.__g = true; } catch (_) {} }
function kvFullNote(env) { elogPush('server', 'Server-Speicher voll / nicht beschreibbar (Cloudflare KV) – keine neuen Trades, bis wieder gespeichert werden kann', false); if (Date.now() - KVFULL_PUSH > 3 * 36e5) { KVFULL_PUSH = Date.now(); pushAll(env, { title: '⚠️ Server-Speicher voll', body: 'Cloudflare KV nimmt nichts an – vorerst keine neuen Trades. Offene Positionen: Stop/Ziele liegen bei Bybit.' }).catch(() => null); } }
async function kvOK(env, cache) { if (cache && cache.v != null) return cache.v; const K = env.__KV0 || env.WDESK; let ok = true; try { await K.put('kvt', String(Date.now())); } catch (e) { ok = false; elogPush('server', 'KV-Schreibprüfung fehlgeschlagen – keine neuen Trades: ' + String((e && e.message) || e).slice(0, 120), true); } if (cache) cache.v = ok; return ok; }
// 🩺 Fehler-Protokoll: Fehler aus allen Server-Läufen sammeln (gleiche zusammengefasst), 7 Tage / max. 300 Einträge
let ELOG = [];
const ELOG_KNOWN = /Deribit.*(403|gesperrt)|^(BTC|ETH) Bybit: HTTP 403|Binance.*(403|451|gesperrt)|Positionierung: keine Daten|HTTP 429|nutzt die gespeicherten Termine/i;
function elogPush(a, m, imp) { ELOG.push({ a, m: String(m || '').replace(/(token|secret|key|sign|password)=?[^\s&,]*/gi, '$1=…').slice(0, 300), imp: !!imp, t: Date.now() }); }
// 📦 Größe der wichtigsten Server-Speicher (stündlich, nacheinander) → Fehler-Protokoll
const SZK = ['snap', 'bx', 'bxcfg', 'eng', 'osnap:BTC', 'osnap:ETH', 'eqh', 'elog', 'whinb', 'L:bx', 'hlw'];
async function szRun(env) {
  const KV = env.WDESK; if (!KV) return; const now = Date.now(), o = (await KV.get('kvsz', 'json')) || { t: 0 };
  if (now - o.t < 3600e3) return; const s = {};
  for (const k of SZK) { try { const v = await KV.get(k); if (v != null) s[k] = v.length; } catch (_) {} }
  await KV.put('kvsz', JSON.stringify({ t: now, s }));
  if ((s.snap || 0) > 8e6) elogPush('server', `App-Stand auf dem Server sehr groß (${(s.snap / 1e6).toFixed(1).replace('.', ',')} MB) – Speichergrenze des Servers in Gefahr`, true);
}
async function elogFlush(env) {
  const items = ELOG; ELOG = []; if (!env.WDESK) return;
  const KV = env.WDESK, now = Date.now(), day = new Date(now).toISOString().slice(0, 10), wc = KVW; KVW = 0;
  if (!items.length && !wc) return;
  const L = (await KV.get('elog', 'json')) || { w: 0, l: [] }; let neu = false; const imp = [];
  L.c = L.c && L.c.d === day ? L.c : { d: day, n: 0 }; L.c.n += wc; // ca. Schreibvorgänge heute (UTC-Tag)
  for (const it of items) {
    const k = it.a + '|' + it.m.replace(/[0-9][0-9.,:]*/g, '#'), e = L.l.find(x => x.k === k);
    if (e) { e.n = (e.n || 1) + 1; e.t = Math.max(e.t, it.t); e.m = it.m; } else { L.l.unshift({ k, a: it.a, m: it.m, n: 1, t0: it.t, t: it.t, kn: ELOG_KNOWN.test(it.m) || undefined }); neu = true; if (it.imp) imp.push(it); }
  }
  L.l = L.l.filter(x => now - x.t < 7 * 864e5).sort((a, b) => b.t - a.t).slice(0, 300);
  for (const it of imp.slice(0, 2)) { try { await pushAll(env, { title: '⚠️ Fehler: ' + (it.a === 'bot' ? 'Bot/Bybit' : it.a), body: it.m.slice(0, 160), sym: '' }); } catch (_) {} }
  if (neu || now - (L.w || 0) > 60 * 60e3) { L.w = now; L.c.n++; try { await KV.put('elog', JSON.stringify(L)); } catch (_) { KVW += wc; } }
}
// Schalter aus der App (Mitteilungen): msg.kind = live | trade | bot | alarm | report | etf … – ausgeschaltet → Server schickt nichts
async function ntOff(env, kind) {
  if (!kind) return false;
  try { const snap = await snapGet(env), raw = snap && snap.data && snap.data.wdesk_notif; const nt = raw ? (typeof raw === 'string' ? JSON.parse(raw) : raw) : null;
    return !!(nt && nt[kind] === false); } catch (_) { return false; }
}
async function pushAll(env, msg, skipAlive) {
  if (msg && msg.kind && await ntOff(env, msg.kind)) return { sent: 0, off: msg.kind };
  const KV = env.__KV0 || env.WDESK; const subs = (await KV.get('subs', 'json')) || []; if (!subs.length) return { sent: 0 };
  const alive = skipAlive ? ((await KV.get('alive', 'json')) || {}) : {}; const keep = [], res = []; let sent = 0, gone = false;
  for (const s of subs) {
    const host = (() => { try { return new URL(s.endpoint).host; } catch (_) { return '?'; } })();
    if (skipAlive && alive[s.dev] && Date.now() - alive[s.dev] < 6 * 60e3) { keep.push(s); res.push({ name: s.name, host, skip: 'App offen' }); continue; } // App ist offen → meldet selbst
    try { const r = await sendPush(env, s, msg); res.push({ name: s.name, host, status: r.status, txt: r.txt }); if (r.status === 404 || r.status === 410) { gone = true; elogPush('server', `Push-Abo von ${s.name || 'Gerät'} ist abgelaufen (Antwort ${r.status}) – App einmal öffnen, dann richtet sie es neu ein`); continue; }
      if (r.status < 300) sent++; else elogPush('server', `Push an ${s.name || 'Gerät'} abgelehnt (Antwort ${r.status}${r.txt ? ' · ' + r.txt.slice(0, 80) : ''})`); }
    catch (e) { const em = String(e && e.message || e); res.push({ name: s.name, host, err: em }); elogPush('server', `Push an ${s.name || 'Gerät'} nicht gesendet: ${em.slice(0, 100)}`); }
    keep.push(s);
  }
  if (gone) await KV.put('subs', JSON.stringify(keep));
  return { sent, res };
}
// 🫀 Server-Wächter: jeder Minuten-Lauf hinterlässt einen Zeitstempel (geschrieben höchstens alle 2 Min. – KV schonen).
// /health (auch ohne Anmeldung) prüft ihn: stehen die Läufe > 10 Min., geht eine Push-Meldung raus (höchstens alle 3 Std.).
const HB_MAX = 10 * 60e3;
async function hbRun(env) {
  const KV = env.WDESK; if (!KV) return; const now = Date.now(), hb = (await KV.get('hb', 'json')) || {};
  if (hb.al) { await pushAll(env, { title: '✅ Server läuft wieder', body: `Die Minuten-Läufe sind zurück${hb.t ? ` (Pause ca. ${Math.round((now - hb.t) / 60e3)} Min.)` : ''}. Bots, Alarme und Stops vom Server arbeiten wieder.`, sym: '' }).catch(() => null); await KV.put('hb', JSON.stringify({ t: now })); return; }
  if (!hb.t || now - hb.t >= 2 * 60e3 - 5e3) await KV.put('hb', JSON.stringify({ t: now }));
}
async function hbCheck(env, now = Date.now()) {
  const KV = env.WDESK; const hb = (await KV.get('hb', 'json')) || {}, age = hb.t ? now - hb.t : null, stale = age == null || age > HB_MAX;
  let pushed = false;
  if (stale && hb.t && (!hb.al || now - hb.al > 3 * 36e5)) {
    await pushAll(env, { title: '⚠️ Server-Läufe stehen', body: `Seit ${Math.round(age / 60e3)} Min. kein Minuten-Lauf mehr – Bots, Alarme und Server-Stops arbeiten gerade nicht. Stop und Ziele bei Bybit bleiben bestehen.`, sym: '' }).catch(() => null);
    await KV.put('hb', JSON.stringify({ ...hb, al: now })); pushed = true;
  }
  return { ok: !stale, age: age == null ? null : Math.round(age / 1000), pushed };
}
// 📅 Bot-Pause um ★★★-Termine (USD): Kalender kommt stündlich als calendar.json aus dem GitHub-Repo
const CAL_URL = 'https://raw.githubusercontent.com/w4cf2z7k76-ai/Trading/main/calendar.json';
let CALC = { t: 0, ev: null }, CALSV = 0; // CALSV: wann diese Instanz zuletzt die Sicherheitskopie geprüft hat
async function calEv() {
  if (CALC.ev && Date.now() - CALC.t < 36e5) return CALC.ev;
  try {
    const r = await fetch(CAL_URL, { cf: { cacheTtl: 900 }, signal: AbortSignal.timeout(6000) }); if (!r.ok) throw new Error('HTTP ' + r.status);
    const j = await r.json();
    CALC = { t: Date.now(), ev: (j.events || []).map(e => ({ t: Date.parse(e.date), title: e.title || '', cc: e.country || '', s: e.impact === 'High' ? 3 : e.impact === 'Medium' ? 2 : 1 })).filter(e => isFinite(e.t)) };
    // letzte gute Liste im Server-Speicher merken (höchstens alle 6 Std.) – für den Fall, dass GitHub gerade nicht antwortet
    const KV = KENV && KENV.WDESK; if (KV && CALC.ev.length && Date.now() - CALSV > 6 * 36e5) { CALSV = Date.now(); try { const o = await KV.get('calok', 'json'); if (!o || Date.now() - o.t > 6 * 36e5) await KV.put('calok', JSON.stringify({ t: Date.now(), ev: CALC.ev })); } catch (_) {} }
  } catch (e) {
    let ev = CALC.ev && CALC.ev.length ? CALC.ev : null; const KV = KENV && KENV.WDESK;
    if (!ev && KV) { try { const o = await KV.get('calok', 'json'); if (o && Array.isArray(o.ev) && o.ev.length) ev = o.ev; } catch (_) {} }
    elogPush('server', `Kalender gerade nicht ladbar (${e.name === 'TimeoutError' ? 'GitHub antwortet nicht' : e.message || e}) – ` + (ev ? 'Termin-Pause nutzt die gespeicherten Termine' : 'Termin-Pause hat gerade keine Termine'), false);
    CALC = { t: Date.now() - 36e5 + (ev ? 10 : 2) * 60e3, ev: ev || [] }; }
  return CALC.ev;
}
// gleiche Regel wie in der App: ★★★ USD, von „b“ Min. vorher bis „a“ Min. nachher
function calPauseAt(ev, now, b, a) { b = +b || 0; a = +a || 0; if (!(b > 0 || a > 0) || !Array.isArray(ev)) return null; let r = null; for (const e of ev) { if (e.s !== 3 || e.cc !== 'USD' || !isFinite(e.t)) continue; if (now >= e.t - b * 6e4 && now < e.t + a * 6e4) { const u = e.t + a * 6e4; if (!r || u > r.u) r = { u, n: e.title, t: e.t }; } } return r; }
const calCfg = c => c === undefined ? { b: 30, a: 15 } : c; // Standard: an (30 Min. vorher, 15 Min. nachher)
const calHM = t => new Date(t).toLocaleTimeString('de-DE', { timeZone: 'Europe/Berlin', hour: '2-digit', minute: '2-digit' });
// 🐋 Hyperliquid-Wale: stündlich Netto-Position (Long minus Short) der 100 größten aktiven Konten in BTC und ETH. Nur Anzeige (Tab „Smart“).
// Die Kontoliste legt ein GitHub-Ablauf täglich als wale.json ins Repo (die Rangliste selbst ist ~40 MB – zu groß für den Server).
const HLW_URL = 'https://raw.githubusercontent.com/w4cf2z7k76-ai/Trading/main/wale.json', HLW_COINS = ['BTC', 'ETH'];
async function hlwRun(env, now = Date.now(), opt = {}) {
  const KV = env.WDESK; if (!KV) return; const o = (await KV.get('hlw', 'json')) || { h: [] };
  if (now - (o.t || 0) < 55 * 60e3 && !opt.force) return;
  o.t = now; let L = null;
  try { const r = await fetch(HLW_URL, { cf: { cacheTtl: 1800 } }); if (r.ok) { const j = await r.json(); L = (j.list || []).filter(x => /^0x[0-9a-f]{40}$/i.test(x.a)).slice(0, 100); o.src = j.updated || null; } } catch (_) {}
  if (!L || !L.length) { o.err = 'Kontoliste (wale.json) fehlt noch – kommt mit dem täglichen GitHub-Ablauf'; await KV.put('hlw', JSON.stringify(o)); return; }
  const hl = async b => { for (let k = 0; k < 2; k++) { try { if (k) await new Promise(r => setTimeout(r, 1500)); const r = await fetch('https://api.hyperliquid.xyz/info', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b), signal: AbortSignal.timeout(8000) }); if (r.ok) return await r.json(); if (r.status !== 429) throw new Error('HTTP ' + r.status); } catch (e) { if (k) throw e; } } throw new Error('HTTP 429'); };
  let mids = {}; try { mids = await hl({ type: 'allMids' }); } catch (_) {}
  const S = {}; HLW_COINS.forEach(c => S[c] = { l: 0, s: 0, nl: 0, ns: 0 }); let ok = 0, bad = 0, em = ''; const FL = [];
  for (let i = 0; i < L.length; i += 5) { // je 5 Konten, kurze Pause – Hyperliquid bremst sonst (429)
    if (i && !opt.fast) await new Promise(r => setTimeout(r, 400));
    await Promise.all(L.slice(i, i + 5).map(async w => { try { const st = await hl({ type: 'clearinghouseState', user: w.a }); ok++;
      (st.assetPositions || []).forEach(x => { const p = x.position || {}, z = +p.szi; if (!S[p.coin] || !isFinite(z) || !z) return; if (z > 0) { S[p.coin].l += z; S[p.coin].nl++; } else { S[p.coin].s += -z; S[p.coin].ns++; } }); } catch (e) { bad++; em = e.message; FL.push(w); } }));
  }
  // gebremste Konten (429) nach kurzer Pause einzeln nachholen
  if (FL.length && ok >= 10) { if (!opt.fast) await new Promise(r => setTimeout(r, 3000)); for (const w of FL.splice(0)) { try { if (!opt.fast) await new Promise(r => setTimeout(r, 250)); const st = await hl({ type: 'clearinghouseState', user: w.a }); ok++; bad--;
      (st.assetPositions || []).forEach(x => { const p = x.position || {}, z = +p.szi; if (!S[p.coin] || !isFinite(z) || !z) return; if (z > 0) { S[p.coin].l += z; S[p.coin].nl++; } else { S[p.coin].s += -z; S[p.coin].ns++; } }); } catch (e) { em = e.message; } } }
  if (ok < L.length / 2) { o.err = `Hyperliquid antwortet nicht (${ok} von ${L.length} Konten, ${em})`; elogPush('daten', `Hyperliquid-Wale: nur ${ok} von ${L.length} Konten abrufbar (${em})`); await KV.put('hlw', JSON.stringify(o)); return; }
  o.err = null; o.n = L.length; o.ok = ok;
  const row = { t: now, ok }; HLW_COINS.forEach(c => { const s = S[c]; row[c] = { net: +(s.l - s.s).toFixed(2), l: +s.l.toFixed(2), s: +s.s.toFixed(2), nl: s.nl, ns: s.ns, px: +mids[c] || null }; });
  o.h = [...(o.h || []), row].filter(r => now - r.t < 60 * 864e5).slice(-1500);
  await KV.put('hlw', JSON.stringify(o));
}
// 📲 Server-Mitteilungen für Dinge, die sonst nur die offene App rechnet: Elliott-Setups der Watchlist, Divergenz am zuletzt offenen Chart,
// USDT.D-Marke, Kalender 15 Min. vorher. Ist die App offen (alive), meldet sie es selbst → Server schickt dann nichts (skipAlive).
// Die Schlüssel der Meldungen sind dieselben wie in der App, damit sie beim Öffnen nicht noch einmal kommt.
const NTS_TF = { '5m': 3e5, '15m': 9e5, '1h': 36e5, '4h': 144e5, '1D': 864e5 };
function ntsSetup(E, B) { // = ewSetup der App
  const z = E.zigzag(B, E.devOf(B)).filter(q => !q.prov), m = E.eMatch(z, { waves: { '1': true, '3': true, '5': true, A: true, C: true }, dir: 'both' }); if (!m) return null;
  const lp = z[z.length - 1], px = B[B.length - 1].c; return { wave: m.wave, side: m.side, age: B.length - 1 - lp.c, stop: m.stop, tp: m.tp, t: B[lp.i].t, valid: m.side * (px - m.stop) > 0 };
}
function ntsDiv(E, B) { // = divFind der App
  const r = E.rsiA(B.map(x => x.c), 14), z = E.zigzag(B, E.devOf(B)).filter(q => !q.prov), out = [];
  [1, -1].forEach(t => { const P = z.filter(q => q.t === t); for (let n = 1; n < P.length; n++) { const a = P[n - 1], b = P[n]; if (!isFinite(r[a.i]) || !isFinite(r[b.i]) || b.i - a.i < 5 || b.i - a.i > 250) continue;
    if (t === 1 && b.p > a.p && r[b.i] < r[a.i] - 2) out.push({ a, b, type: 'bear', ra: r[a.i], rb: r[b.i] });
    if (t === -1 && b.p < a.p && r[b.i] > r[a.i] + 2) out.push({ a, b, type: 'bull', ra: r[a.i], rb: r[b.i] }); } });
  out.sort((x, y) => x.b.i - y.b.i); return out;
}
async function ntsRun(env, now = Date.now(), opt = {}) {
  const KV = env.WDESK; if (!KV) return; const snap = await snapGet(env), D = (snap && snap.data) || {};
  const jp = v => { try { return typeof v === 'string' ? JSON.parse(v) : v; } catch (_) { return null; } };
  const nt = jp(D.wdesk_notif) || {}; if (!nt.on) return;
  const [subs, st0] = await Promise.all([KV.get('subs', 'json'), KV.get('ntsrv', 'json')]); if (!(subs || []).length) return;
  const st = st0 || {}, before = JSON.stringify(st), seen = new Set(st.seen || []), E = makeEngine({ acct: { bal: 0 }, data: {}, notify: () => {} });
  const kl = opt.bars || ((code, tf) => klines(code, tf, 1000, 'bybit'));
  const send = async (kind, title, body, nav, key) => { if (seen.has(key)) return; seen.add(key); await pushAll(env, { kind, title, body, nav, key, sym: (nav && nav.sym) || '' }, true); };
  // 1) Kalender: ★★★-Termine der gewählten Länder, 15 Min. vorher
  if (nt.cal !== false) { const calf = jp(D.wdesk_calf) || {}, cc = Array.isArray(calf.cc) ? calf.cc : ['USD'];
    for (const e of await calEv()) { if (e.s < 3 || (cc.length && !cc.includes(e.cc))) continue; const dm = e.t - now;
      if (dm > 0 && dm <= 15 * 60e3) await send('cal', `📅 In ${Math.max(1, Math.round(dm / 6e4))} Min.: ${e.cc} ${e.title} ★★★`, 'Vorsicht mit offenen Positionen', { act: 'cal', sym: null }, e.t + '|' + e.title); } }
  // 2) USDT.D: alle 5 Min., Meldung beim Kreuzen deiner Marke
  const al = (jp(D.wdesk_usdtd) || {}).alert;
  if (nt.usdtd !== false && al > 0 && now - (st.udT || 0) >= 5 * 60e3) { st.udT = now;
    try { const g = opt.ud != null ? { market_cap_percentage: { usdt: opt.ud } } : (await (await fetch('https://api.coingecko.com/api/v3/global', { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(6000) })).json()).data;
      const d = g && g.market_cap_percentage && g.market_cap_percentage.usdt;
      if (d > 0) { const p = st.ud; if (p && p.a === al && (p.d - al) * (d - al) < 0) { const up = d > al;
          await send('usdtd', '💵 ' + (up ? `USDT.D über ${deNum(al)} % gestiegen` : `USDT.D unter ${deNum(al)} % gefallen`), `Jetzt ${d.toFixed(3).replace('.', ',')} % · ${up ? 'meist Druck auf Bitcoin' : 'meist Rückenwind für Bitcoin'}`, { sym: null }, 'ud|' + al + '|' + (up ? 1 : -1) + '|' + Math.floor(now / 36e5)); }
        st.ud = { d, a: al, t: now }; } } catch (_) {} }
  // 3) Elliott-Setups der Watchlist nach jedem Kerzenschluss deiner Zeiteinheit
  if (nt.setup) { const tf = NTS_TF[nt.stf] ? nt.stf : '4h', ms = NTS_TF[tf], cand = Math.floor(now / ms) * ms - ms;
    if (st.setT !== cand && now - (cand + ms) >= 60e3) { st.setT = cand; const wl = jp(D.wdesk_srvwl) || {}, L = Object.entries(wl).filter(([, c]) => /^[A-Z0-9]{2,20}USDT$/.test(c)).slice(0, 120), found = [];
      await bxPool(L, 6, async ([y, code]) => { try { const k = await kl(code, tf); if (!k || k.err) return; const B = k.bars.filter(b => b.t + ms <= now); if (B.length < 60) return; const e = ntsSetup(E, B); if (e && e.valid && e.age <= 1) found.push({ y, px: B[B.length - 1].c, e }); } catch (_) {} });
      const WN = { '1': 'Welle 1', '3': 'Welle 3', '5': 'Welle 5', A: 'Welle A', C: 'Welle C' };
      for (const f of found) await send('setup', `🌊 ${f.y.replace(/\/USDT?$/, '')} ${tf}: ${WN[f.e.wave]} ${f.e.side > 0 ? 'Long' : 'Short'}`, `Kurs ${deNum(f.px)} · Stop ${deNum(f.e.stop)} · Ziel ${deNum(f.e.tp)}`, { sym: f.y, tf }, f.y + '|' + tf + '|' + f.e.t + '|' + f.e.wave); } }
  // 4) Divergenz am zuletzt offenen Chart nach jedem Kerzenschluss
  const v = jp(D.wdesk_divsrc), dms = v && NTS_TF[v.tf];
  if (nt.div !== false && dms && v.code && /^[A-Z0-9]{2,20}USDT$/.test(v.code)) { const cand = Math.floor(now / dms) * dms - dms, dk = v.sym + '|' + v.tf + '|' + cand;
    if (st.divT !== dk && now - (cand + dms) >= 60e3) { st.divT = dk;
      try { const k = await kl(v.code, v.tf); if (k && !k.err) { const B = k.bars.filter(b => b.t + dms <= now); if (B.length >= 60) { const Dv = ntsDiv(E, B), d = Dv[Dv.length - 1];
        if (d && B.length - 1 - d.b.c <= 2) { const bear = d.type === 'bear', rs = `RSI ${bear ? 'schwächer' : 'stärker'} (${Math.round(d.rb)} statt ${Math.round(d.ra)})`;
          await send('div', `${bear ? '▼ Bärische' : '▲ Bullische'} RSI-Divergenz · ${v.sym} ${v.tf}`, `${bear ? 'Neues Hoch' : 'Neues Tief'} ${deNum(d.b.p)}, aber ${rs} – möglich: Ende Welle 5 / C`, { sym: v.sym, tf: v.tf }, v.sym + '|' + v.tf + '|' + B[d.b.i].t + '|' + d.type); } } } } catch (_) {} } }
  st.seen = [...seen].slice(-300); if (JSON.stringify(st) !== before) await KV.put('ntsrv', JSON.stringify(st));
}
// 🏦 BTC-ETF: große Zu-/Abflüsse (ab 500 Mio. $) als Push – Daten legt ein GitHub-Ablauf täglich als etf.json ins Repo.
// Höchstens einmal pro Stunde nachsehen; jeder große Tag wird nur einmal gemeldet. Abschaltbar in der App (Mitteilungen › BTC-ETF).
const ETF_URL = 'https://raw.githubusercontent.com/w4cf2z7k76-ai/Trading/main/etf.json', ETF_MIN = 500;
async function etfRun(env, now = Date.now()) {
  const KV = env.WDESK; if (!KV) return; const st = (await KV.get('etfst', 'json')) || {}; if (now - (st.t || 0) < 55 * 60e3) return;
  st.t = now; let j = null; try { const r = await fetch(ETF_URL, { cf: { cacheTtl: 600 } }); if (r.ok) j = await r.json(); } catch (_) {}
  const D = (j && Array.isArray(j.days)) ? j.days : [], big = D.filter(x => Math.abs(+x.v) >= ETF_MIN), seen = new Set(st.p || []);
  if (!st.init) { st.init = 1; st.p = big.map(x => x.d).slice(-20); await KV.put('etfst', JSON.stringify(st)); return; } // erster Lauf: Altes nicht melden
  const neu = big.filter(x => !seen.has(x.d) && D.indexOf(x) >= D.length - 3);
  if (neu.length) {
    let on = true; try { const snap = await snapGet(env), nt = snap && snap.data && jp(snap.data.wdesk_notif); if (nt && nt.etf === false) on = false; } catch (_) {}
    for (const x of neu) { seen.add(x.d); if (!on) continue; const v = +x.v, a = Math.abs(v), f = (v >= 0 ? '+' : '−') + (a >= 1000 ? (a / 1000).toFixed(2).replace('.', ',') + ' Mrd. $' : Math.round(a) + ' Mio. $'), dd = x.d.split('-').reverse().join('.');
      await pushAll(env, { title: v > 0 ? '🏦 Großer ETF-Zufluss' : '🏦 Großer ETF-Abfluss', body: `US-Bitcoin-ETFs am ${dd}: ${f}`, sym: '' }).catch(() => null); }
    st.p = [...seen].sort().slice(-20);
  }
  await KV.put('etfst', JSON.stringify(st));
}
// 🔁 GitHub-Abläufe anstoßen, wenn GitHubs eigene Zeitpläne ausfallen (Secret GH_TOKEN: nur „Actions: Read and write“ für das Repo Trading).
// Kalender stündlich um :05, ETF an US-Handelstagen 22–10 Uhr (Berlin) stündlich um :35 – nur wenn der Ablauf in der letzten Stunde nicht lief.
const GH_REPO = 'w4cf2z7k76-ai/Trading';
const GH_JOBS = [
  { k: 'kal', wf: 'kalender.yml', n: 'Kalender', min: 5, when: () => true },
  { k: 'etf', wf: 'etf.yml', n: 'ETF-Zuflüsse', min: 35, when: (h, wd) => (h >= 22 && wd >= 1 && wd <= 5) || (h <= 10 && wd >= 2 && wd <= 6) },
];
function berlinParts(t) { const f = new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Berlin', weekday: 'short', hour: '2-digit', minute: '2-digit', day: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(t)), g = k => (f.find(x => x.type === k) || {}).value;
  return { h: +g('hour'), m: +g('minute'), d: g('day'), wd: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(g('weekday')) }; }
async function ghApi(env, path, init = {}) {
  return fetch('https://api.github.com/repos/' + GH_REPO + path, { ...init, headers: { 'Authorization': 'Bearer ' + env.GH_TOKEN, 'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'wellen-desk', ...(init.body ? { 'Content-Type': 'application/json' } : {}) }, signal: AbortSignal.timeout(8000) });
}
async function ghRun(env, now = Date.now()) {
  if (!env.GH_TOKEN || !env.WDESK) return; const b = berlinParts(now), hk = b.d + '-' + b.h; let st = null;
  for (const j of GH_JOBS) {
    if (b.m < j.min || !j.when(b.h, b.wd)) continue;
    if (!st) st = (await env.WDESK.get('ghst', 'json')) || {}; if (st[j.k] === hk) continue; st[j.k] = hk;
    try {
      const r = await ghApi(env, `/actions/workflows/${j.wf}/runs?per_page=1`);
      if (r.status === 401 || r.status === 403) throw new Error(`GitHub-Schlüssel ungültig oder abgelaufen (HTTP ${r.status}) – neuen GH_TOKEN anlegen`);
      if (!r.ok) throw new Error('GitHub HTTP ' + r.status);
      const last = ((await r.json()).workflow_runs || [])[0], lt = last ? Date.parse(last.created_at) : 0;
      if (last && (last.status === 'in_progress' || last.status === 'queued' || now - lt < 60 * 60e3)) continue; // lief gerade oder vor < 1 Std.
      const d = await ghApi(env, `/actions/workflows/${j.wf}/dispatches`, { method: 'POST', body: JSON.stringify({ ref: 'main' }) });
      if (d.status === 401 || d.status === 403) throw new Error(`GitHub-Schlüssel darf keine Abläufe starten (HTTP ${d.status}) – Recht „Actions: Read and write“ prüfen`);
      if (d.status !== 204) throw new Error('Start fehlgeschlagen, GitHub HTTP ' + d.status);
    } catch (e) { elogPush('server', `GitHub-Anstoß ${j.n}: ${e && e.name === 'TimeoutError' ? 'GitHub antwortet nicht (8 s)' : (e && e.message || e)}`, false); }
  }
  if (st) await env.WDESK.put('ghst', JSON.stringify(st));
}
// Kurse für die Wachliste (Hoch/Tief der letzten 2 Minuten), Binance mit Bybit als Ersatz
const okxId = sym => sym.replace(/USDT$/, '-USDT');
const deNum = v => { try { return new Intl.NumberFormat('de-DE', { maximumFractionDigits: v < 10 ? 4 : v < 1000 ? 2 : 1 }).format(v); } catch (_) { return String(v); } };
async function hiLo(sym) {
  const fromK = (k, src) => (Array.isArray(k) && k.length ? { h: Math.max(...k.map(x => +x[2])), l: Math.min(...k.map(x => +x[3])), c: +k[0][4] > 0 ? +k[0][4] : +k[k.length - 1][4], src } : null);
  const alt = { XAUUSDT: 'PAXGUSDT', XAUTUSDT: 'PAXGUSDT', EURUSDUSDT: 'EURUSDT' }[sym] || sym; // Ersatz-Codes für Börsen ohne TradFi
  const tries = [
    ['bybit', async () => { const r = await kFetch(`https://api.bybit.com/v5/market/kline?category=linear&symbol=${sym}&interval=1&limit=2`); if (!r.ok) return null; const j = await r.json(); return fromK(j && j.result && j.result.list, 'bybit'); }],
    ['binance-vision', async () => { const r = await kFetch(`https://data-api.binance.vision/api/v3/klines?symbol=${alt}&interval=1m&limit=2`); if (!r.ok) return null; const k = await r.json(); return fromK(k.slice().reverse(), 'binance-vision'); }],
    ['binance', async () => { const r = await kFetch(`https://api.binance.com/api/v3/klines?symbol=${alt}&interval=1m&limit=2`); if (!r.ok) return null; const k = await r.json(); return fromK(k.slice().reverse(), 'binance'); }],
    ['okx', async () => { const r = await kFetch(`https://www.okx.com/api/v5/market/candles?instId=${okxId(alt)}&bar=1m&limit=2`); if (!r.ok) return null; const j = await r.json(); return fromK(j && j.data, 'okx'); }],
  ];
  const errs = [];
  for (const [n, f] of tries) { try { const v = await f(); if (v && isFinite(v.h) && isFinite(v.l)) return v; errs.push(n); } catch (_) { errs.push(n); } }
  return { err: 'keine Quelle erreichbar (' + errs.join(', ') + ')' };
}
async function watchRun(env) {
  const KV = env.WDESK; if (!KV || !vapidJwk(env)) return { skip: 'setup' };
  const w = await KV.get('watch', 'json'); if (!w || !w.items || !w.items.length) return { skip: 'empty' };
  const now = Date.now(), sent = (await KV.get('sent', 'json')) || {};
  const live = x => !sent[x.id] || (x.rep && now - sent[x.id] > Math.max(15, +x.cd || 60) * 6e4); // Wiederholen: nach Pause erneut
  const act = w.items.filter(live), syms = [...new Set(act.filter(x => x.cond === 'above' || x.cond === 'below').map(x => x.sym))].slice(0, 20); const ext = act.filter(x => x.cond === 'pct24' || x.cond === 'move').slice(0, 20);
  if (!syms.length && !ext.length) return { skip: 'done' };
  const px = {}; await Promise.all(syms.map(async s => { px[s] = await hiLo(s); }));
  // 24h-Änderung (Bybit-Ticker) und schnelle Bewegung (1-Min-Kerzen über X Minuten)
  const xi = {}; await Promise.all(ext.map(async x => { try {
    if (x.cond === 'pct24') { const r = await kFetch(`https://api.bybit.com/v5/market/tickers?category=linear&symbol=${x.sym}`); const j = await r.json(); const t = j && j.result && (j.result.list || [])[0]; if (t) xi[x.id] = { ch: +t.price24hPcnt * 100, c: +t.lastPrice }; }
    else { const n = Math.max(2, Math.min(240, +x.win || 15)); const r = await kFetch(`https://api.bybit.com/v5/market/kline?category=linear&symbol=${x.sym}&interval=1&limit=${n + 1}`); const j = await r.json(); const k = j && j.result && j.result.list; if (Array.isArray(k) && k.length > 1) { const c = +k[0][4], o = +k[k.length - 1][1]; xi[x.id] = { ch: (c - o) / o * 100, c }; } }
  } catch (_) {} }));
  const lp = x => { const L = x.tl; if (!L || !isFinite(+L.t1) || !isFinite(+L.t2) || +L.t2 === +L.t1) return x.p; return +L.p1 + (+L.p2 - +L.p1) * (now - +L.t1) / (+L.t2 - +L.t1); };
  const hits = act.filter(x => {
    if (x.cond === 'pct24' || x.cond === 'move') { const i = xi[x.id]; if (!i || !isFinite(i.ch)) return false; const lim = Math.abs(+x.p); if (!(lim > 0)) return false; const ok = x.side === 'up' ? i.ch >= lim : x.side === 'dn' ? i.ch <= -lim : Math.abs(i.ch) >= lim; if (ok) { x.chNow = i.ch; x.cNow = i.c; } return ok; }
    if (!px[x.sym] || px[x.sym].err) return false; const p = lp(x); if (!isFinite(p)) return false; x.pNow = p; return x.cond === 'above' ? px[x.sym].h >= p : px[x.sym].l <= p; });
  if (!hits.length) return { hits: 0 };
  for (const x of hits.slice(0, 6)) { sent[x.id] = now;
    if (x.chNow != null) { await pushAll(env, { kind: 'alarm', title: x.title + ` (${x.chNow >= 0 ? '+' : ''}${x.chNow.toFixed(2).replace('.', ',')} %)`, body: (x.body ? x.body + ' · ' : '') + 'Kurs ' + deNum(x.cNow), tag: x.id + '-' + now, nav: x.nav || null }, true); continue; }
    const c = px[x.sym].c; await pushAll(env, { kind: 'alarm', title: x.tl ? x.title + ' (' + (x.cond === 'above' ? 'nach oben' : 'nach unten') + ' bei ' + deNum(x.pNow) + ')' : x.title, body: (x.body ? x.body + ' · ' : '') + 'Kurs ' + deNum(c), tag: x.rep ? x.id + '-' + now : x.id, nav: x.nav || null }, true); }
  const cut = now - 14 * 864e5; for (const k in sent) if (sent[k] < cut) delete sent[k];
  await KV.put('sent', JSON.stringify(sent));
  return { hits: hits.length };
}

// ================= ☁️ Bots auf dem Server =================
// Solange keine App offen ist, rechnet der Server die Bots jede Minute weiter.
// Der Rechen-Code unten (zwischen den Markierungen) wird beim Bauen UNVERÄNDERT aus der App (index.html) übernommen.
function makeEngine(ctx) {
  const SY = { ro: false };
  const S = { sym: null, tf: '15m', bars: [], tfms: 9e5, tfData: {}, custom: null, src: 'binance', full: false, bg: true };
  const AC = ctx.acct; AC.pos = AC.pos || []; AC.ord = AC.ord || []; AC.hist = AC.hist || []; AC.bots = AC.bots || [];
  let uid = Math.max(Date.now(), ...AC.pos.map(p => +p.id || 0), ...AC.hist.map(p => +p.id || 0));
  const toast = () => {}, shotLater = () => {}, alCheck = () => {}, divNotify = () => {}, saveAcct = () => {}, renderAcct = () => {}, renderPanel = () => {};
  const notify = (kind, title, body, nav) => ctx.notify(kind, title, body, nav, S.sym);
  const svHold = o => !!(ctx.hold && ctx.hold(o));
  const calPauseNow = () => ctx.calp || null;
  // Live-Analyse: Zeichnungen landen im gespeicherten Stand, nicht auf einem Bildschirm
  const store = (k, v) => { if (v === undefined) return jp(ctx.data[k]); ctx.data[k] = JSON.stringify(v); };
  const save = () => {}, req = () => {}, renderSheet = () => {}, $ = () => null, laIsOpen = () => false;
  // Server führt nur Bots und deren Positionen – deine Hand-Trades bleiben bei der App
  const mine = o => o.key === pkey() && !o.replay && (AC.bots.includes(o) || o.bot != null);
  // ---- ab hier: Code aus der App ----
  const TFMS={'1m':6e4,'5m':3e5,'15m':9e5,'1h':36e5,'4h':144e5,'1D':864e5,'1W':6048e5,'1M':26298e5};
  const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));
  function fmt(p){if(p==null||!isFinite(p))return '–';const a=Math.abs(p);const d=a>=1000?1:a>=10?2:a>=2?3:a>=0.1?4:6;return p.toLocaleString('de-DE',{minimumFractionDigits:d,maximumFractionDigits:d})}
  const pct=v=>(v*100).toFixed(1).replace('.',',')+' %';
  const ff=v=>String(v).replace('.',',');
  const retr=(a,b,f)=>b-(b-a)*f;
  function analyze(d){
 const P=d.pts.map(q=>q.p),n=P.length;const R={lines:[],zones:[],checks:[],stats:[],valid:true};
 const L=(p,label,color,dash,x0)=>R.lines.push({p,label,color,dash,x0:x0||0});
 const Z=(a,b,color,x0,label)=>R.zones.push({a,b,color,x0:x0||0,label});
 switch(d.type){
 case 'hline':if(n)L(P[0],'Linie','#58a6ff',0,0);break;
 case 'fib':if(n<2)break;
  [0,.236,.382,.5,.618,.786,1].forEach(f=>L(retr(P[0],P[1],f),ff(f),f===.618||f===.5?'#f0b90b':'#8b949e',0,0));
  Z(retr(P[0],P[1],.618),retr(P[0],P[1],.65),'rgba(240,185,11,.16)',0,'Golden Pocket');
  R.stats.push(['Bewegung',fmt(P[1]-P[0])+' ('+pct((P[1]-P[0])/P[0])+')']);break;
 case 'ext':if(n<3)break;
  [.618,1,1.272,1.6,1.809,2,2.618].forEach(f=>L(P[2]+(P[1]-P[0])*f,ff(f),f<=1.272?'#f5e663':'#7bc96f',0,2));break;
 case 'ew':case 'diag':{
  if(n<2)break;const dir=Math.sign(P[1]-P[0])||1,w1=P[1]-P[0];
  if(n===2){[.382,.5,.618,.786].forEach(f=>L(retr(P[0],P[1],f),'W2 '+ff(f),'#58a6ff',1,1));Z(retr(P[0],P[1],.5),retr(P[0],P[1],.618),'rgba(88,166,255,.13)',1,'Zielzone W2');L(P[0],'W2 ungültig','#ef5350',1,1)}
  if(n===3){[1,1.618,2.618].forEach(f=>L(P[2]+w1*f,'W3 '+ff(f)+'×W1',f===1.618?'#f0b90b':'#26a69a',1,2));Z(P[2]+w1*1.618,P[2]+w1*1,'rgba(38,166,154,.1)',2,'Ziel W3')}
  if(n===4){[.236,.382,.5].forEach(f=>L(retr(P[2],P[3],f),'W4 '+ff(f),'#58a6ff',1,3));Z(retr(P[2],P[3],.236),retr(P[2],P[3],.382),'rgba(88,166,255,.13)',3,'Zielzone W4');if(d.type==='ew')L(P[1],'W4 ungültig (Hoch W1)','#ef5350',1,3)}
  if(n===5){[.618,1,1.618].forEach(f=>L(P[4]+w1*f,'W5 '+ff(f)+'×W1','#26a69a',1,4));L(P[4]+(P[3]-P[0])*.618,'W5 0,618×(0→3)','#f0b90b',1,4)}
  if(n===6){[.382,.5,.618].forEach(f=>L(retr(P[0],P[5],f),'Korrektur '+ff(f),'#d2a8ff',1,5));Z(retr(P[0],P[5],.382),retr(P[0],P[5],.618),'rgba(210,168,255,.1)',5,'ABC-Zielzone')}
  if(n>=3)R.checks.push({t:'Welle 2 läuft nicht über den Start (0) hinaus',ok:dir*(P[2]-P[0])>0});
  if(n>=4)R.checks.push({t:'Welle 3 übersteigt das Ende von Welle 1',ok:dir*(P[3]-P[1])>0});
  if(n>=5){if(d.type==='diag')R.checks.push({t:'Welle 4 überschneidet Welle 1 (typisch Diagonale)',ok:dir*(P[4]-P[1])<=0,soft:true});
   else R.checks.push({t:'Welle 4 dringt nicht in Welle 1 ein',ok:dir*(P[4]-P[1])>0})}
  if(n>=6){const a=Math.abs(w1),b=Math.abs(P[3]-P[2]),c=Math.abs(P[5]-P[4]);
   R.checks.push({t:'Welle 3 ist nicht die kürzeste',ok:!(b<a&&b<c)});
   if(d.type==='diag'){const w2=Math.abs(P[1]-P[2]),w4=Math.abs(P[3]-P[4]);const cv=b<a&&c<b&&w4<w2;R.checks.push({t:cv?'Linien laufen zusammen (kontrahierend)':'Linien laufen nicht zusammen',ok:cv,soft:true});R.pattern=(cv?'Diagonale':'Diagonale?')+' – endend (W5/C) o. führend (W1/A)'}
   const ex=dir*(P[5]-P[3])>0;R.checks.push({t:ex?'Welle 5 übersteigt Welle 3':'Welle 5 verkürzt (Truncation)',ok:ex,soft:true});
   R.stats.push(['Trend',dir>0?'Aufwärts':'Abwärts'],['W2-Retracement',pct((P[1]-P[2])/w1)],['W3 / W1',ff((b/a).toFixed(3))],['W4-Retracement',pct((P[3]-P[4])/(P[3]-P[2]))],['W5 / W1',ff((c/a).toFixed(3))])}
  break;}
 case 'abc':{
  if(n<2)break;const a=P[1]-P[0],dir=Math.sign(a)||1;
  if(n===2){[.382,.5,.618,.786,1].forEach(f=>L(retr(P[0],P[1],f),'B '+ff(f),f===.618?'#f0b90b':'#58a6ff',1,1));Z(retr(P[0],P[1],.382),retr(P[0],P[1],.618),'rgba(88,166,255,.1)',1,'B hier → Zigzag');Z(retr(P[0],P[1],.618),retr(P[0],P[1],1),'rgba(210,168,255,.08)',1,'B hier → Flat')}
  if(n>=3){const rb=(P[1]-P[2])/a;
   const fl=rb<=.618?[.618,1,1.272,1.618]:rb<=1?[.618,1,1.382,1.618]:[1,1.618,2.618];
   fl.forEach(f=>L(P[2]+a*f,'C '+ff(f)+'×A',f===1?'#f0b90b':'#d2a8ff',1,2));
   R.stats.push(['B-Retracement',pct(rb)]);
   if(n===3)R.pattern=rb<=.618?'→ Zigzag erwartet':rb<=1?'→ Flat erwartet':rb<=1.618?'→ Irregular/Running Flat':'B zu weit (>161,8 %)';
   if(n>=4){const rc=Math.abs(P[3]-P[2])/Math.abs(a),cEnd=dir*(P[3]-P[1])/Math.abs(a),cb=rb?rc/Math.abs(rb):0;let pat;
    if(rb<=.618){pat='Zigzag (5-3-5)';R.checks.push({t:'B retraced max. 61,8 % von A',ok:rb>0});R.checks.push({t:'C schließt jenseits von A',ok:cEnd>0,soft:true})}
    else if(rb<=1){pat=cEnd<0?'Verkürztes Flat (3-3-5)':cEnd<=.1?'Normales Flat (3-3-5)':'Erweitertes Flat (3-3-5)';
     R.checks.push({t:'B retraced mind. 61,8 % von A',ok:true});R.checks.push({t:'C max. 161,8 % von A',ok:rc<=1.618});R.checks.push({t:'C erreicht mind. 61,8 % von B',ok:cb>=.618})}
    else if(rb<=1.618){if(cEnd>0){pat='Irregular Flat (3-3-5)';R.checks.push({t:'B überschießt Start max. 61,8 %',ok:true});R.checks.push({t:'C max. 261,8 % von A',ok:rc<=2.618})}
     else{pat='Running Flat (3-3-5)';R.checks.push({t:'B überschießt Start max. 61,8 %',ok:true});R.checks.push({t:'C erreicht mind. 61,8 % von B',ok:cb>=.618})}}
    else{pat='Keine Standard-Korrektur';R.checks.push({t:'B überschießt Start um mehr als 61,8 %',ok:false})}
    R.pattern=pat;R.stats.unshift(['Muster',pat]);R.stats.push(['C / A',ff(rc.toFixed(3))])}}
  break;}
 case 'tri':{
  if(n<2)break;const dir=Math.sign(P[1]-P[0])||1,I=d.pts.map(q=>q.i);
  if(n>=4)R.checks.push({t:'C übersteigt A nicht',ok:dir*(P[3]-P[1])<0});
  if(n>=5)R.checks.push({t:'D übersteigt B nicht',ok:dir*(P[4]-P[2])>0});
  if(n===5){L(P[4]+(P[3]-P[2])*.618,'E ≈ 0,618×C','#ffa657',1,4);L(P[4]+(P[3]-P[2])*.8,'E ≈ 0,8×C','#ffa657',1,4)}
  if(n>=5){const sAC=(P[3]-P[1])/((I[3]-I[1])||1),sBD=(P[4]-P[2])/((I[4]-I[2])||1);
   const ac=i=>P[1]+sAC*(i-I[1]),bd=i=>P[2]+sBD*(i-I[2]);const conv=Math.abs(ac(I[4])-bd(I[4]))<Math.abs(ac(I[1])-bd(I[1]));
   const h=Math.abs(P[1]-P[2])||1,len=(I[4]-I[1])||1;const up=dir>0?sAC:sBD,lo=dir>0?sBD:sAC;const nu=up*len/h,nl=lo*len/h;
   let pat=!conv?'Sich ausdehnendes Dreieck (sehr selten)':Math.abs(nu)<.15&&nl>.15?'Aufsteigendes Dreieck':Math.abs(nl)<.15&&nu<-.15?'Abfallendes Dreieck':'Symmetrisches Dreieck';
   R.pattern=pat+' (3-3-3-3-3)';R.stats.push(['Muster',R.pattern],['Breite (A–B)',fmt(h)])}
  if(n>=6){R.checks.push({t:'E übersteigt C nicht (E muss die Linie nicht erreichen)',ok:dir*(P[5]-P[3])<0,soft:true});
   L(P[5]-dir*Math.abs(P[1]-P[2]),'Ausbruchsziel (Thrust)','#ffa657',0,5)}
  break;}
 case 'sk':{
  if(n<2)break;const dir=Math.sign(P[1]-P[0])||1,a=P[1]-P[0];
  const z1=retr(P[0],P[1],.5),z2=retr(P[0],P[1],.667);
  Z(z1,z2,'rgba(88,166,255,.2)',1,'Golden Zone');
  [[.5,'GKL 0,5'],[.559,'GKL 0,559'],[.618,'GKL 0,618'],[.667,'GKL 0,667']].forEach(([f,l])=>L(retr(P[0],P[1],f),l,'#58a6ff',0,1));
  L(P[0],'Invalidierung (0)','#ef5350',1,0);
  const entry=retr(P[0],P[1],.618),sl=P[0];
  R.stats.push(['Richtung',dir>0?'Long (aufwärts)':'Short (abwärts)'],['Golden Zone',fmt(Math.min(z1,z2))+' – '+fmt(Math.max(z1,z2))]);
  if(n>=3){const r=(P[1]-P[2])/a;const F=[1,1.272,1.6,1.809,2];const T=F.map(f=>P[2]+a*f);
   T.forEach((t,k)=>L(t,ff(F[k]),k<2?'#f5e663':'#7bc96f',0,2));
   Z(T[0],T[1],'rgba(245,230,99,.07)',2,'Ziel C');Z(T[2],T[4],'rgba(123,201,111,.08)',2,'Extension-Zone');
   const inZ=r>=.5&&r<=.667;
   R.checks.push({t:'B in der Golden Zone (Retracement '+pct(r)+')',ok:inZ,soft:!inZ&&r>=.382&&r<=.786});
   R.checks.push({t:'B hält oberhalb/unterhalb von Punkt 0',ok:dir*(P[2]-P[0])>0});
   const bi=Math.round(d.pts[2].i);let act=-1;for(let i=Math.max(0,bi+1);i<S.bars.length;i++){if(dir*(S.bars[i].c-P[1])>0){act=i;break}}
   R.checks.push({t:act>=0?'Aktiviert: Schlusskurs jenseits von A':'Noch nicht aktiviert (kein Schluss jenseits A)',ok:act>=0,soft:act<0});
   const risk=Math.abs(entry-sl);
   R.stats.push(['Einstieg (GKL 0,618)',fmt(entry)],['Stop (Punkt 0)',fmt(sl)]);
   T.forEach((t,k)=>R.stats.push(['CRV bis C '+ff(F[k]),ff((Math.abs(t-entry)/risk).toFixed(2))+' R']))}
  break;}
 }
 R.valid=R.checks.filter(c=>!c.soft).every(c=>c.ok);
 return R;
}
  function zigzag(B,dev){
 if(B.length<3)return[];const piv=[];let trend=0,hi={i:0,p:B[0].h},lo={i:0,p:B[0].l},cand=null;
 for(let i=1;i<B.length;i++){const b=B[i];
  if(trend===0){if(b.h>hi.p)hi={i,p:b.h};if(b.l<lo.p)lo={i,p:b.l};
   if((hi.p-lo.p)/lo.p>dev){if(hi.i>lo.i){piv.push({...lo,t:-1,c:i});trend=1;cand={...hi}}else{piv.push({...hi,t:1,c:i});trend=-1;cand={...lo}}}continue}
  if(trend===1){if(b.h>=cand.p)cand={i,p:b.h};else if((cand.p-b.l)/cand.p>dev){piv.push({...cand,t:1,c:i});trend=-1;cand={i,p:b.l}}}
  else{if(b.l<=cand.p)cand={i,p:b.l};else if((b.h-cand.p)/cand.p>dev){piv.push({...cand,t:-1,c:i});trend=1;cand={i,p:b.h}}}
 }
 if(cand)piv.push({...cand,t:trend,prov:true});return piv;
}
  const DEVS=[.005,.01,.02,.03,.05,.08,.12,.2];
  function nearestDev(v){return DEVS.reduce((a,b)=>Math.abs(b-v)<Math.abs(a-v)?b:a)}
  function ewaBase(B){const n=Math.min(150,B.length);let s=0;for(let i=B.length-n;i<B.length;i++)s+=(B[i].h-B[i].l)/B[i].c;return s/n}
  function ewaLevels(B){if(!S.devAuto&&S.dev)return[S.dev];const b=ewaBase(B);return[2.5,4,6,9,13].map(m=>clamp(b*m,.003,.35))}
  const HTFF={'1m':5,'3m':5,'5m':3,'15m':4,'30m':2,'1h':4,'2h':2,'4h':6,'6h':4,'12h':2,'1D':7,'1d':7,'3D':2,'1W':4,'1w':4};
  function ewaHtf(B){const f=HTFF[S.tf]||4;return htfTrend(B,f)}
  function ewaVol(B,a,b){let s=0,n=0;for(let i=Math.min(a,b)+1;i<=Math.max(a,b);i++){s+=B[i].v||0;n++}return n?s/n:0}
  function ewaGrade(B,P,I,RS,htf){const n=P.length,d=Math.sign(P[1]-P[0])||1,q=P.map(v=>d*v),g=[];const G=(t,ok,w)=>g.push({t,ok:!!ok,w});
 const w1=q[1]-q[0];
 if(n>=3){const r2=(q[1]-q[2])/w1;G(`Welle 2 korrigiert ${pct(r2)} (ideal 50–61,8 %)`,r2>=.45&&r2<=.7,15)}
 if(n>=4){const r3=(q[3]-q[2])/w1;G(`Welle 3 = ${ff(r3.toFixed(2))}× Welle 1 (ideal ≈ 1,618)`,r3>=1.38&&r3<=2.8,20);
  const v3=ewaVol(B,I[2],I[3]),v1=ewaVol(B,I[0],I[1]);if(v1>0&&v3>0)G('Volumen in Welle 3 höher als in Welle 1',v3>v1,12)}
 if(n>=5){const r4=(q[3]-q[4])/(q[3]-q[2]),r2=(q[1]-q[2])/w1;G(`Welle 4 korrigiert ${pct(r4)} (ideal 23,6–50 %)`,r4>=.2&&r4<=.52,15);
  G('Wechsel: Welle 2 und 4 unterschiedlich tief',Math.abs(r2-r4)>=.15||Math.abs((I[2]-I[1])-(I[4]-I[3]))>=Math.max(I[2]-I[1],I[4]-I[3])*.5,8)}
 if(n>=6){const r5=(q[5]-q[4])/w1,alt=(q[5]-q[4])/(q[3]-q[0]);G(`Welle 5 = ${ff(r5.toFixed(2))}× Welle 1 (ideal 0,618–1,618)`,(r5>=.55&&r5<=1.7)||(alt>=.55&&alt<=.7),10);
  if(RS&&isFinite(RS[I[3]])&&isFinite(RS[I[5]]))G('RSI-Divergenz am Ende von Welle 5',d>0?RS[I[5]]<RS[I[3]]:RS[I[5]]>RS[I[3]],10);
  const v5=ewaVol(B,I[4],I[5]),v3=ewaVol(B,I[2],I[3]);if(v5>0&&v3>0)G('Volumen in Welle 5 schwächer als in Welle 3',v5<v3,8)}
 // Richtung der nächsten erwarteten Bewegung vs. höhere Zeiteinheit
 const nextDir=n===6?-d:(n%2===1?d:-d);if(htf)G(`Höhere Zeiteinheit zeigt ${htf>0?'aufwärts':'abwärts'}${htf===nextDir?' – passt':' – Gegenwind'}`,htf===nextDir,10);
 const tw=g.reduce((s,x)=>s+x.w,0),sc=tw?Math.round(g.reduce((s,x)=>s+(x.ok?x.w:0),0)/tw*100):0;return{score:sc,g}}
  function ewaRules(P,full){const d=Math.sign(P[1]-P[0])||1,q=P.map(v=>d*v),n=q.length;
 if(n>=3&&!(q[2]>q[0]&&q[2]<q[1]))return false;if(n>=4&&!(q[3]>q[1]))return false;if(n>=5&&!(q[4]<q[3]&&q[4]>q[1]))return false;
 if(n>=6){if(!(q[5]>q[4]))return false;const a=q[1]-q[0],b=q[3]-q[2],c=q[5]-q[4];if(b<a&&b<c)return false}return true}
  const EWA_ST={3:'Welle 3 erwartet',4:'Welle 3 läuft · danach Welle 4',5:'in Welle 4/5 · Welle 5 erwartet',6:'Impuls 1–5 fertig · Korrektur erwartet'};
  function ewaFind(B){const lv=ewaLevels(B),RS=rsiA(B.map(b=>b.c),14),htf=ewaHtf(B),C=[];
 lv.forEach((dev,li)=>{const z=zigzag(B,dev);if(z.length<3)return;const L=z.length-1;
  // Impuls-Zählungen (vollständig oder laufend), letzter Punkt = jüngster Pivot
  for(const n of [6,5,4,3]){for(const end of n===6?[L,L-1]:[L]){const st=end-n+1;if(st<0)continue;const pts=z.slice(st,end+1);const P=pts.map(x=>x.p),I=pts.map(x=>x.i);
    if(!ewaRules(P))continue;{const px=B[B.length-1].c,d0=Math.sign(P[1]-P[0])||1;if(n<=3?d0*(px-P[0])<0:n<=5?d0*(px-P[1])<0:false)continue}const G=ewaGrade(B,P,I,RS,htf);const age=B.length-1-I[I.length-1];
    // Folge-ABC nach fertigem Impuls
    if(n===6&&end<L){const nx=z.slice(end,L+1);if(nx.length>=3){const ab=[pts[5],...nx.slice(1,4)].map(x=>({i:x.i,p:x.p}));const A=analyze({type:'abc',pts:ab});
      if(A.checks.every(c=>c.ok||c.soft))C.push({type:'abc',pts:ab,imp:pts.map(x=>({i:x.i,p:x.p})),score:Math.round(G.score*.9),g:G.g,dev,li,status:ab.length>=4?'ABC-Korrektur '+(A.pattern||''):'Korrektur läuft · Welle C erwartet',rank:G.score+30-li*2})}}
    C.push({type:'ew',pts:pts.map(x=>({i:x.i,p:x.p})),score:G.score,g:G.g,dev,li,status:EWA_ST[n],rank:G.score*(.55+.1*Math.min(4,G.g.length))+(n-3)*4-(age>40?10:0)-(end<L?8:0)})}}
  // Dreieck A–E
  if(z.length>=6){const pts=z.slice(L-5).map(x=>({i:x.i,p:x.p}));const A=analyze({type:'tri',pts});if(A.checks.length&&A.checks.every(c=>c.ok)&&!/ausdehn/i.test(A.pattern||''))C.push({type:'tri',pts,score:70,g:[{t:A.pattern||'Dreieck',ok:true,w:1}],dev,li,status:(A.pattern||'Dreieck')+' · Ausbruch erwartet',rank:78})}
 });
 C.sort((a,b)=>b.rank-a.rank);const good=C.filter(c=>c.score>=35);const best=good[0]||C[0]||null;if(best&&best.score<35)best.status+=' (schwach)';
 const sig=c=>c.type+':'+c.pts.map(p=>p.i).join(',');const alt=best?(good.length?good:C).find(c=>sig(c)!==sig(best)&&(c.status!==best.status||Math.abs(c.pts[0].i-best.pts[0].i)>3)):null;
 return{best,alt,htf,levels:lv}}
  function skFind(B){const lv=ewaLevels(B),htf=ewaHtf(B),C=[],atr=(()=>{let s=0;for(let i=B.length-14;i<B.length;i++)s+=B[i].h-B[i].l;return s/14})();
 lv.forEach((dev,li)=>{const z=zigzag(B,dev);for(let k=z.length-1;k>=Math.max(2,z.length-2);k--){const o=z[k-2],a=z[k-1],b=z[k],imp=a.p-o.p,d=Math.sign(imp);if(!d)continue;const r=(a.p-b.p)/imp;if(r<.382||r>.786)continue;
  const g=[];const G=(t,ok,w)=>g.push({t,ok:!!ok,w});G(`Rücksetzer ${pct(r)} (ideal Golden Zone 50–66,7 %)`,r>=.5&&r<=.667,30);
  G('Impuls kräftig (≥ 3× ATR)',Math.abs(imp)>=atr*3,20);const vi=ewaVol(B,o.i,a.i),vb=ewaVol(B,a.i,b.i);if(vi>0&&vb>0)G('Rücksetzer mit weniger Volumen',vb<vi,20);
  if(htf)G(`Höhere Zeiteinheit ${htf===d?'passt':'dagegen'}`,htf===d,20);const px=B[B.length-1].c;G('Kurs noch über/unter Punkt 0',d*(px-o.p)>0,10);
  const tw=g.reduce((s,x)=>s+x.w,0),sc=Math.round(g.reduce((s,x)=>s+(x.ok?x.w:0),0)/tw*100);C.push({pts:[o,a,b].map(x=>({i:x.i,p:x.p})),score:sc,g,dev,rank:sc-(z.length-1-k)*15-li})}});
 C.sort((a,b)=>b.rank-a.rank);return C[0]||null}
  function rsiA(cl,n){const o=new Array(cl.length).fill(NaN);let g=0,l=0;for(let i=1;i<cl.length;i++){const d=cl[i]-cl[i-1],u=Math.max(d,0),w=Math.max(-d,0);if(i<=n){g+=u;l+=w;if(i===n){g/=n;l/=n;o[i]=l===0?100:100-100/(1+g/l)}}else{g=(g*(n-1)+u)/n;l=(l*(n-1)+w)/n;o[i]=l===0?100:100-100/(1+g/l)}}return o}
  const fR=v=>(v>=0?'+':'')+ff(v.toFixed(2))+' R';
  const fin=Number.isFinite;
  const pkey=()=>S.custom?'csv:'+S.custom:S.src+':'+S.sym;
  const lastP=()=>S.bars[S.bars.length-1].c;
  const nowT=()=>S.full?S.bars[S.bars.length-1].t:Date.now();
  const isRp=()=>!!S.full;
  const pmode=p=>p.mode||'fut';
  const TYPN={market:'Market',limit:'Limit',stop:'Stop-Order',trail:'Trailing-Einstieg'};
  function money(v){return (v<0?'-':'')+'$'+Math.abs(v).toLocaleString('de-DE',{minimumFractionDigits:2,maximumFractionDigits:2})}
  function used(){let u=0;AC.pos.forEach(p=>{u+=pmode(p)==='spot'?p.entry*p.qty:p.entry*p.qty/(p.lev||1)});AC.bots.forEach(b=>{if(b.state!=='stopped'&&b.state!=='done')u+=b.inv});return u}
  const avail=()=>AC.bal-used();
  const liqPrice=(dir,entry,lev)=>entry*(1-dir*(1/lev-.005));
  function sizeOf(o,price){
 if(fin(o.qin)&&o.qin>0&&price>0){const qty=o.qu==='coin'?o.qin:o.qin/price,notional=qty*price,dist=fin(o.sl)?Math.abs(price-o.sl):null;return{qty,margin:o.mode==='spot'?notional:notional/o.lev,notional,risk$:dist!=null?qty*dist:notional}}
 if(o.mode==='spot'&&fin(o.sl)&&o.sl<price&&!(fin(o.stake)&&o.stake>0)){const bs=fin(o.base)?o.base:AC.bal,av=fin(o.av)?o.av:avail(),r$=bs*o.riskPct/100,q0=r$/(price-o.sl),notional=Math.max(0,Math.min(q0*price,av)),qty=notional/price;return{qty,margin:notional,notional,risk$:qty*(price-o.sl),capped:q0*price>av}}
 if(o.mode==='spot'){const notional=Math.max(0,Math.min(fin(o.stake)&&o.stake>0?o.stake:AC.bal*o.amtPct/100,avail()));const qty=notional/price;return{qty,margin:notional,notional,risk$:fin(o.sl)?qty*Math.abs(price-o.sl):notional}}
 const dist=Math.abs(price-o.sl);if(fin(o.stake)&&o.stake>0){const notional=o.stake*o.lev,qty=notional/price;return{qty,margin:o.stake,notional,risk$:qty*dist}}
 const qty=(fin(o.base)?o.base:AC.bal)*o.riskPct/100/dist,notional=qty*price;return{qty,margin:notional/o.lev,notional,risk$:qty*dist}}
  function openPos(o,price){
 if(o.mode!=='spot'&&!fin(o.sl))return null;
 if(fin(o.sl)&&o.dir*(price-o.sl)<=0)return null;
 const z=sizeOf(o,price);if(!(z.qty>0))return null;
 if(z.margin>avail()+1e-6){toast(o.mode==='spot'?'Nicht genug Guthaben':'Nicht genug Margin – Hebel erhöhen oder Risiko senken');return null}
 const fee=price*z.qty*AC.fee;AC.bal-=fee;const lev=o.mode==='spot'?1:o.lev;
 const p={id:++uid,key:o.key,label:o.label,mode:o.mode,lev,liq:o.mode==='spot'?null:liqPrice(o.dir,price,lev),dir:o.dir,entry:price,qty0:z.qty,qty:z.qty,
  sl:fin(o.sl)?o.sl:null,sl0:fin(o.sl)?o.sl:null,tps:o.tps.map(t=>({...t,hit:false})),be:o.be,trail:o.trail||0,tst:o.tst||null,ttp:o.ttp||0,csl:!!o.csl,ext:price,t0:nowT(),real:-fee,risk$:z.risk$,replay:o.replay,exits:[],tf:o.tf||curTf(),strat:o.strat||null};
 AC.pos.push(p);shotLater(p,'a');return p}
  function closePart(p,px,q,why){if(SY.ro)return;q=Math.min(q,p.qty);if(q<=0)return;const fee=px*q*AC.fee,pnl=(px-p.entry)*p.dir*q-fee;AC.bal+=pnl;p.real+=pnl;p.qty-=q;p.exits.push({px,q,why});
 if(p.qty<=p.qty0*1e-6)finishPos(p,why)}
  function finishPos(p,why){AC.pos=AC.pos.filter(x=>x!==p);const qx=p.exits.reduce((s,e)=>s+e.q,0)||1,avg=p.exits.reduce((s,e)=>s+e.px*e.q,0)/qx,r=p.real/(p.risk$||1);
 AC.hist.push({key:p.key,label:p.label,mode:pmode(p),lev:p.lev||1,dir:p.dir,entry:p.entry,exit:avg,pnl:p.real,R:r,t0:p.t0,t1:nowT(),why,replay:!!p.replay,bot:p.bot||null,wave:p.wave||null,id:p.id,tf:p.btf||p.tf||null,strat:p.bot?'Elliott-Bot':(p.strat||null),copy:p.copy||undefined,note:''});shotLater(p,'b');
 toast(`${p.dir>0?'Long':'Short'} geschlossen (${why}): ${money(p.real)} · ${fR(r)}`);if(!p.replay)notify(p.bot?'bot':'trade',`${p.real>=0?'✅':'❌'} ${p.label} ${p.dir>0?'Long':'Short'} geschlossen`,`${why} · ${money(p.real)} · ${fR(r)}`,{tab:p.bot?'bots':pmode(p),pid:p.id})}
  function whySL(p){if(p.wr&&p.sl!==p.sl0)return'Wellen-Stop';if(p.sl===p.sl0)return'Stop';if(p.sl===p.entry)return'Break-even';return p.dir*(p.sl-p.entry)>0?'Trailing-Stop':'Stop'}
  function onPrice(h,l,c,closed){if(SY.ro)return;let ch=false;const fresh=new Set();if(fin(c))AC.pos.forEach(p=>{if(mine(p))p.lpx=c});try{alCheck(h,l,c);if(closed&&!S.bg)setTimeout(divNotify,50)}catch(_){}
 AC.ord.filter(mine).forEach(o=>{const d=o.dir;let fp=null;
  if(o.type==='limit'){if(d>0?l<=o.price:h>=o.price)fp=o.price}
  else if(o.type==='stop'){if(d>0?h>=o.price:l<=o.price)fp=o.price}
  else if(o.type==='trail'){
   if(!o.act){if(!fin(o.price)||(d>0?l<=o.price:h>=o.price)){o.act=true;o.ext=d>0?l:h;ch=true}}
   else{o.ext=d>0?Math.min(o.ext,l):Math.max(o.ext,h);const trg=o.ext*(1+d*o.tpct/100);if(d>0?h>=trg:l<=trg)fp=trg}}
  if(fp!=null){AC.ord=AC.ord.filter(x=>x!==o);ch=true;const p=openPos(o,fp);
   if(p){fresh.add(p.id);toast(`${TYPN[o.type]} ${p.dir>0?'Long':'Short'} ausgeführt @ ${fmt(fp)}`);notify('trade',`📥 ${p.label}: ${TYPN[o.type]} ausgeführt`,`${p.dir>0?'Long':'Short'} @ ${fmt(fp)}`,{tab:pmode(p)});if(p.sl!=null&&!p.csl&&(p.dir>0?l<=p.sl:h>=p.sl))closePart(p,p.sl,p.qty,'Stop')}
   else toast(`${TYPN[o.type]} verworfen – Stop/Guthaben passt beim Auslösen nicht`)}});
 AC.pos.filter(p=>mine(p)&&!svHold(p)).forEach(p=>{if(fresh.has(p.id))return;const d=p.dir;
  if(p.sl!=null){const hit=p.csl?(closed&&(d>0?c<=p.sl:c>=p.sl)):(d>0?l<=p.sl:h>=p.sl);if(hit){closePart(p,p.csl?c:p.sl,p.qty,whySL(p)+(p.csl?' (Kerzenschluss)':''));ch=true;return}}
  if(p.liq!=null&&(d>0?l<=p.liq:h>=p.liq)){closePart(p,p.liq,p.qty,'Liquidation');ch=true;return}
  if(p.ttOn){p.ttExt=d>0?Math.max(p.ttExt,h):Math.min(p.ttExt,l);const trg=p.ttExt*(1-d*p.ttp/100);if(d>0?l<=trg:h>=trg){closePart(p,trg,p.qty,'Trailing-TP');ch=true;return}}
  p.tps.forEach((t,k)=>{if(t.hit||!AC.pos.includes(p))return;if(d>0?h>=t.p:l<=t.p){t.hit=true;ch=true;const last=p.tps.every(x=>x.hit);
    if(last&&p.ttp>0){p.ttOn=true;p.ttExt=t.p;toast('Letztes Ziel erreicht – Trailing-TP läuft weiter')}
    else{closePart(p,t.p,last?p.qty:p.qty0*t.pct/100,'TP '+(k+1));if(!last)notify(p.bot?'bot':'trade',`🎯 ${p.label}: Ziel ${k+1} erreicht`,`@ ${fmt(t.p)} · ${t.pct} % geschlossen`,{tab:p.bot?'bots':pmode(p)})}
    if(k===0&&p.be&&AC.pos.includes(p))p.sl=p.sl==null?p.entry:(d>0?Math.max(p.sl,p.entry):Math.min(p.sl,p.entry))}});
  if(AC.pos.includes(p)&&p.trail>0){p.ext=d>0?Math.max(p.ext,h):Math.min(p.ext,l);/* Nachzieh-Stop ab: sofort | +1 R | nach Ziel 1 */const r0=p.sl0!=null?Math.abs(p.entry-p.sl0):0,on=!p.tst||p.tst==='now'||!(r0>0)||(p.tst==='tp1'?p.tps.some(t=>t.hit):d*(p.ext-p.entry)>=r0);if(on){const ns=p.ext*(1-d*p.trail/100);if(p.sl==null||d*(ns-p.sl)>0){p.sl=ns;ch=true}}}});
 if(botTick(h,l,c))ch=true;
 if(closed&&eBotTick(true))ch=true;
 if(ch){saveAcct();renderAcct();renderPanel()}}
  function botSell(bt,px){const pnl=(px-bt.buyP)*bt.qty-px*bt.qty*AC.fee;AC.bal+=pnl;bt.pnl+=pnl;bt.qty=0}
  function botTick(h,l,c){if(SY.ro)return;let ch=false;
 AC.bots.filter(b=>mine(b)&&!svHold(b)).forEach(bt=>{if(bt.state==='stopped'||bt.state==='done'||bt.type==='elliott')return;
  if(bt.type==='channel'){
   if(bt.state==='wait'){if(l<=bt.low){bt.qty=bt.inv/bt.low;bt.buyP=bt.low;const f=bt.low*bt.qty*AC.fee;AC.bal-=f;bt.pnl-=f;bt.state='hold';bt.just=true;ch=true;notify('bot','📥 '+bt.label+' Channel-Bot',`Gekauft @ ${fmt(bt.low)}`)}}
   else if(bt.state==='hold'){if(bt.just)bt.just=false;
    else if(bt.stop&&l<=bt.stop){botSell(bt,bt.stop);bt.state='stopped';ch=true;toast('Channel-Bot: Stop ausgelöst – Bot beendet');notify('bot','🛑 '+bt.label+' Channel-Bot','Stop ausgelöst – Bot beendet')}
    else if(h>=bt.high){botSell(bt,bt.high);bt.cyc++;bt.state=bt.auto?'wait':'done';ch=true;toast(`Channel-Bot: Zyklus ${bt.cyc} abgeschlossen`);notify('bot','✅ '+bt.label+' Channel-Bot',`Zyklus ${bt.cyc} verkauft @ ${fmt(bt.high)} · gesamt ${money(bt.pnl)}`)}}}
  else{const Lv=bt.levels;
   bt.slots.forEach((s,i)=>{if(s.held&&!s.just&&h>=Lv[i+1]){const px=Lv[i+1],pnl=(px-s.buyP)*s.qty-px*s.qty*AC.fee;AC.bal+=pnl;bt.pnl+=pnl;s.held=false;bt.cyc++;ch=true}});
   bt.slots.forEach(s=>s.just=false);
   if(bt.stop&&l<=bt.stop){bt.slots.forEach(s=>{if(s.held){const pnl=(bt.stop-s.buyP)*s.qty-bt.stop*s.qty*AC.fee;AC.bal+=pnl;bt.pnl+=pnl;s.held=false}});bt.state='stopped';ch=true;toast('Grid-Bot: Stop ausgelöst – Bot beendet');notify('bot','🛑 '+bt.label+' Grid-Bot','Stop ausgelöst – Bot beendet');return}
   bt.slots.forEach((s,i)=>{const L=Lv[i];if(!s.armed&&h>=Lv[i+1])s.armed=true;
    if(!s.held&&s.armed&&l<=L){s.held=true;s.just=true;s.qty=bt.inv/bt.slots.length/L;s.buyP=L;const f=L*s.qty*AC.fee;AC.bal-=f;bt.pnl-=f;ch=true}})}});
 return ch}
  const curTf=()=>S.custom?'csv':S.tf;
  const tfName=tf=>tf==='csv'?'CSV':tf;
  const WNAME={'1':'Welle 1','3':'Welle 3','5':'Welle 5',A:'Welle A',C:'Welle C'};
  function impOK(q){const w1=q[1]-q[0],w3=q[3]-q[2],w5=q[5]-q[4];return q[1]>q[0]&&q[2]<q[1]&&q[2]>q[0]&&q[3]>q[1]&&q[4]<q[3]&&q[4]>q[1]&&q[5]>q[4]&&q[5]>q[3]&&!(w3<w1&&w3<w5)}
  function eMatch(z,cfg){const n=z.length;if(n<3)return null;const last=z[n-1],res=[];
 for(const s of [1,-1]){const P=len=>{const a=[];for(let k=len;k>=1;k--)a.push(s*z[n-k].p);return a};const hi=s*last.t===1;
  if(hi){
   if(n>=8){const q=P(8);if(impOK(q.slice(0,6))&&q[6]<q[5]&&q[7]>q[6]&&q[7]<q[5]){const rb=(q[7]-q[6])/(q[5]-q[6]);if(rb>=.382&&rb<=.886)res.push({len:8,wave:'C',side:-s,stop:s*q[7],tp:s*(q[7]-(q[5]-q[6])),names:['0','1','2','3','4','5','A','B']})}}
   if(n>=6){const q=P(6);if(impOK(q))res.push({len:6,wave:'A',side:-s,stop:s*q[5],tp:s*(q[5]-.382*(q[5]-q[0])),names:['0','1','2','3','4','5']})}}
  else{
   if(n>=5){const q=P(5),w3=q[3]-q[2];if(q[1]>q[0]&&q[2]>q[0]&&q[2]<q[1]&&q[3]>q[1]&&q[4]<q[3]&&q[4]>q[1]&&w3>=q[1]-q[0]&&(q[3]-q[4])/w3<=.618)res.push({len:5,wave:'5',side:s,stop:s*q[4],tp:s*(q[4]+(q[1]-q[0])),names:['0','1','2','3','4']})}
   if(n>=4){const q=P(4);if(q[1]<q[0]&&q[2]>q[1]&&q[2]<q[0]&&q[3]<q[1]){const rb=(q[2]-q[1])/(q[0]-q[1]),rc=(q[2]-q[3])/(q[0]-q[1]);if(rb>=.382&&rb<=.886&&rc>=.618&&rc<=1.618)res.push({len:4,wave:'1',side:s,stop:s*q[3],tp:s*(q[3]+.618*(q[0]-q[3])),names:['5','A','B','C']})}}
   {const q=P(3);if(q[1]>q[0]&&q[2]<q[1]&&q[2]>q[0]){const r=(q[1]-q[2])/(q[1]-q[0]);if(r>=.382&&r<=.786)res.push({len:3,wave:'3',side:s,stop:s*q[2],tp:s*(q[2]+1.618*(q[1]-q[0])),names:['0','1','2']})}}}}
 const ok=res.filter(m=>cfg.waves[m.wave]&&(cfg.dir==='both'||(cfg.dir==='long')===(m.side>0)));if(!ok.length)return null;
 ok.sort((a,b)=>b.len-a.len);return ok[0]}
  /* 🌊 Wellen-Reiter: Impuls 0→1, Einstieg in der Zone (61,8 %) oder beim Ausbruch über 1, Stop unter 0 (bzw. Welle-2-Tief), Stop nur an Wellenpunkten nachziehen. Short gespiegelt. */
const WR_Z=.618,WR_X=.786,WR_B=.0015,WR_F={S:.5,M:.75,L:1}; // Wellen-Größe: klein / mittel / groß (Anteil der automatischen Größe)
function wrSetup(Z,B,i,cfg,dev,blk){let k=Z.length;while(k>0&&Z[k-1].c>i)k--;if(k<2)return null;const o=Z[k-2],a=Z[k-1];if(o.t===a.t)return null;const d=a.t===1?1:-1;
 const imp=Math.abs(a.p-o.p);if(imp<1.7*dev*a.p)return null;if(B[a.i].t<=(blk||0))return null;if(cfg.dir&&cfg.dir!=='both'&&(cfg.dir==='long')!==(d>0))return null;
 return{d,o:{p:o.p,t:B[o.i].t},a:{p:a.p,t:B[a.i].t},imp,ex:a.p,n:Math.max(3,a.i-o.i),k:0}}
function wrStep(s,x,mode){const d=s.d;s.k++;s.ex=d>0?Math.min(s.ex,x.l):Math.max(s.ex,x.h);
 if(d>0?x.l<=s.o.p:x.h>=s.o.p)return{act:'drop',why:'Kurs hinter Punkt 0'};
 const r=d*(s.a.p-s.ex)/s.imp;if(r>WR_X)return{act:'drop',why:'Rücksetzer tiefer als 78,6 %'};const tp=s.ex+d*1.618*s.imp;
 if(mode!=='brk'&&r>=WR_Z&&d*(s.a.p-x.c)>0)return{act:'in',how:'Zone',sl:s.o.p*(1-d*WR_B),tp};
 if(d*(x.c-s.a.p)>0){if(mode==='zone')return{act:'drop',why:'Zone verpasst – Welle 3 läuft ohne uns'};return{act:'in',how:'Ausbruch',sl:s.ex*(1-d*WR_B),tp}}
 if(s.k>3*s.n+5)return{act:'drop',why:'zu lange keine Entscheidung'};return null}
function wrStop(w,Z,B,i){const d=w.d;let ai=-1;for(let j=i;j>=0;j--)if(B[j].t<=w.at){ai=B[j].t===w.at?j:-1;break}if(ai<0)return null;
 const H=[{i:ai,p:w.ap}];for(const q of Z)if(q.i>ai&&q.c<=i&&q.t===d)H.push(q);let best=null;
 for(const h of H){let ex=null;for(let j=h.i+1;j<=i;j++){const b=B[j];ex=ex==null?(d>0?b.l:b.h):(d>0?Math.min(ex,b.l):Math.max(ex,b.h));if(d*(b.c-h.p)>0){const s=ex*(1-d*WR_B);if(best==null||d*(s-best)>0)best=s;break}}}return best}
function wrTick(bt,tf,st,kr,onClose){const live=S.src==='binance'&&!S.full&&tf!==curTf();if(!onClose&&!live)return false;
 const B=tfBars(tf);if(!B||B.length<30)return false;const i=B.length-1,lt=B[i].t;if(st.wrT===lt)return false;const first=st.wrT==null;st.wrT=lt;
 const dev=(bt.dev||devOf(B))*(WR_F[bt.wrs]||WR_F.M),Z=zigzag(B,dev).filter(p=>!p.prov),mode=bt.wre||'both',my=AC.pos.filter(p=>p.bot===bt.id&&p.btf===tf);
 if((bt.tfOff||[]).includes(tf)){st.wr=null;st.last=tfName(tf)+': ⏸ Zeiteinheit aus';return true}
 if(my.length){st.wrBlk=lt;st.wr=null;my.forEach(p=>{if(!p.wr||p.sl==null)return;const ns=wrStop(p.wr,Z,B,i);if(ns!=null&&p.dir*(ns-p.sl)>0&&p.dir*(lastP()-ns)>0){p.sl=ns;st.last=`${tfName(tf)}: 🌊 Stop an Wellenpunkt nachgezogen → ${fmt(ns)}`;if(!isRp())toast(st.last)}});
  st.view={k:'wrp',txt:'🌊 Position läuft – der Stop wandert nur an Wellenpunkte (Tief von Welle 2, dann Welle 4 …)'};return true}
 if(!st.wr){const s=wrSetup(Z,B,i,bt,dev,st.wrBlk);if(s){const tg=`${tfName(tf)}: 🌊 ${s.d>0?'Long':'Short'}`;
   if(bt.htf&&htfTrend(B,tf==='5m'?12:4)!==s.d){st.wrBlk=s.a.t;st.last=tg+' – gefiltert (Trend höhere ZE)'}
   else{st.wr=s;const j0=B.findIndex(b=>b.t===s.a.t)+1;for(let j=j0;j<i&&st.wr;j++){const r=wrStep(s,B[j],mode);if(r){st.wrBlk=s.a.t;st.wr=null;st.last=tg+' – '+(r.act==='drop'?'verworfen ('+r.why+')':'schon vorbei (vor dem Start)')}}}}}
 const s=st.wr;if(!s){st.view={k:'wr0',txt:'🌊 wartet auf einen neuen Impuls (0 → 1)'};return true}
 const tg=`${tfName(tf)}: 🌊 ${s.d>0?'Long':'Short'}`,r=wrStep(s,B[i],mode);
 if(r&&r.act==='drop'){st.wrBlk=s.a.t;st.wr=null;st.last=tg+' – verworfen ('+r.why+')';return true}
 if(r&&r.act==='in'){st.wrBlk=lt;st.wr=null;if(first&&bt.skipFirst){st.last=tg+' – beim Start schon vorbei';return true}
  eOpenBot(bt,tf,st,{side:s.d,wave:'3',tp:r.tp,wr:{d:s.d,at:s.a.t,ap:s.a.p,how:r.how}},lastP(),r.sl,dev,kr,tg+' ('+r.how+')');return true}
 const zp=s.a.p-s.d*WR_Z*s.imp;st.view={k:'wr'+s.a.t,txt:`🌊 ${s.d>0?'Long':'Short'} vorbereitet: ${mode!=='brk'?`Zone ${fmt(zp)} (61,8 %)`:''}${mode==='both'?' oder ':''}${mode!=='zone'?`Ausbruch ${s.d>0?'über':'unter'} ${fmt(s.a.p)}`:''} · Stop ${s.d>0?'unter':'über'} 0 (${fmt(s.o.p)})`};return true}
function htfTrend(B,f){const a=[];for(let i=B.length-1;i>=0;i-=f)a.unshift(B[i].c);if(a.length<5)return 0;const k=2/(Math.min(20,a.length)+1);let e=a[0];a.forEach(v=>e=v*k+e*(1-k));return a[a.length-1]>=e?1:-1}
  function aggBars(B,src,dst){if(!B.length||dst<src||dst%src)return null;if(dst===src)return B;const out=[];let cur=null;
 for(const b of B){const k=Math.floor(b.t/dst)*dst;if(!cur||cur.t!==k){cur={t:k,o:b.o,h:b.h,l:b.l,c:b.c,v:b.v||0};out.push(cur)}else{cur.h=Math.max(cur.h,b.h);cur.l=Math.min(cur.l,b.l);cur.c=b.c;cur.v+=b.v||0}}
 if((B[B.length-1].t+src)%dst!==0)out.pop();return out}
  function tfBars(tf){if(tf===curTf())return S.bars;
 if(S.src==='binance'&&!S.full&&tf!=='csv'){const c=S.tfData[tf];return c&&c.sym===S.sym?c.bars.slice(0,-1):null}
 return tf==='csv'?null:aggBars(S.bars,S.tfms,TFMS[tf])}
  const devOf=B=>{const n=Math.min(150,B.length);let s=0;for(let i=B.length-n;i<B.length;i++)s+=(B[i].h-B[i].l)/B[i].c;return nearestDev(s/n*4)};
  function eMig(bt){if(!bt.tfs){bt.tfs=[bt.tf||curTf()];bt.st={}}bt.st=bt.st||{};if(bt.type==='elliott'&&bt.tp1r!==false){bt.tp1r=false}if(bt.type==='elliott'){if(bt.fine)bt.fine=false;if(bt.ud)bt.ud=false;if(bt.wtf)bt.wtf=null;if(bt.kelly){const u=Math.round(((bt.kr&&bt.kr.pct)||bt.risk||1)/100*(AC.bal||0));bt.riskUsd=bt.riskUsd>0?bt.riskUsd:(u>=5?u:20);bt.kelly=false;bt.kr=null}}}
  const ELT={'15m':'5m','1h':'15m','4h':'1h','1D':'4h'};
  function eTfCfg(c,tf){return c&&c.wtf&&c.wtf[tf]?{...c,waves:c.wtf[tf]}:c}
  function eOpenBot(bt,tf,st,m,px,sl,dev,kr,tg){if(m.side*(px-sl)<=0){st.last=tg+' – verworfen (Kurs schon hinter Stop)';return}
 const dist=Math.abs(px-sl)/px,lev=Math.max(1,Math.min(bt.lev,Math.floor(.9/(dist+.006))));
 const tps=m.wr?(bt.wrx==='half'&&m.side*(m.tp-px)>0?[{p:m.tp,pct:50}]:[]):bt.tp&&m.side*(m.tp-px)>0?[{p:m.tp,pct:50},{p:px+m.side*Math.abs(m.tp-px)*6,pct:50}]:[];
 if(tps.length&&bt.tp1r!==false){const r1=Math.abs(px-sl);if(Math.abs(tps[0].p-px)<r1){tps[0].p=px+m.side*r1;if(Math.abs(tps[1].p-px)<2*r1)tps[1].p=px+m.side*2*r1}}
 if(kr&&kr.paused){st.last=tg+' – ⏸ Pause nach 5 Verlusten';return}
 {const dh=bt.dlb?{pc:bt.dlb}:botDayHit();if(dh){st.last=tg+' – ⏸ Tageslimit Bots erreicht';if(!bt.dlb&&AC.gdbN!==dh.d){AC.gdbN=dh.d;notify('bot','🛑 Bots: Tagesverlust '+ff(dh.pc.toFixed(1))+' %',`Grenze ${ff(dh.mx)} % erreicht – keine neuen Bot-Trades bis Mitternacht. Laufende Positionen behalten Stop und Ziele.`)}return}}
 {const mx=bt.dmx!=null?+bt.dmx:(+AC.gdd||0);if(mx>0&&!isRp()){const n=AC.pos.filter(q=>q.bot!=null&&!q.replay&&q.dir===m.side).length;if(n>=mx){st.last=`${tg} – übersprungen (schon ${n} Bot-Trades ${m.side>0?'Long':'Short'}, Grenze ${mx})`;return}}}
 {const cp=isRp()?null:calPauseNow();if(cp){st.last=`${tg} – ⏸ Termin-Pause bis ${calHM(cp.u)} (${cp.n})`;if(AC.gcalN!==cp.t){AC.gcalN=cp.t;notify('bot','⏸ Bots: Termin-Pause',`${cp.n} um ${calHM(cp.t)} – keine neuen Bot-Trades bis ${calHM(cp.u)}. Laufende Positionen behalten Stop und Ziele.`)}return}}
 const p=openPos({key:pkey(),label:(S.custom||S.sym)+' 🤖'+tfName(tf),mode:'fut',dir:m.side,sl,tps,be:true,trail:m.wr?0:dev*100,tst:bt.tst||'1r',ttp:0,csl:false,riskPct:kr?kr.pct:bt.riskUsd>0&&AC.bal>0?bt.riskUsd/AC.bal*100:bt.risk,base:kr?kr.base:undefined,lev,replay:isRp()},px);
 if(p){p.bot=bt.id;p.btf=tf;p.wave=m.wave;if(m.wr)p.wr=m.wr;bt.trades++;st.last=`${tg} eröffnet @ ${fmt(px)}`;toast('🤖 '+st.last);notify('bot','🤖 '+(S.custom||S.sym)+(m.wr?' 🌊 Wellen-Reiter':' Elliott-Bot'),st.last)}else st.last=tg+' – abgelehnt (Margin)'}
  function eFineLive(bt,tf,st,kr){const pd=st.pend,L0=ELT[tf];if(!pd||!L0)return false;const now=nowT(),px=lastP(),d=pd.side,drop=w=>{st.pend=null;st.last=pd.tg+' – verworfen ('+w+')';return true};
 if(d>0?px<=pd.stop:px>=pd.stop)return drop('Setup ungültig vor Bestätigung');
 const LB=tfBars(L0);if(!LB||!LB.length){if(now>pd.end)return drop('keine Bestätigung auf '+tfName(L0));return false}
 const ms=TFMS[L0];let ch=false;
 for(const x of LB){if(x.t<pd.t0||x.t+ms>now||(pd.lt!=null&&x.t<=pd.lt))continue;pd.lt=x.t;pd.n=(pd.n||0)+1;ch=true;
  if(d>0?x.l<=pd.stop:x.h>=pd.stop)return drop('Setup ungültig vor Bestätigung');
  if(pd.pl==null||(d>0?x.l<pd.pl:x.h>pd.pl)){pd.pl=d>0?x.l:x.h;pd.plN=pd.n}
  const H=pd.h||(pd.h=[]);
  if(pd.n>=3&&pd.n-pd.plN>=1&&H.length){const hh=d>0?Math.max(...H.slice(-5)):Math.min(...H.slice(-5));
   if(d>0?x.c>hh:x.c<hh){let a=0,k=0;for(let i=Math.max(1,LB.length-15);i<LB.length;i++){const b=LB[i],q=LB[i-1];a+=Math.max(b.h-b.l,Math.abs(b.h-q.c),Math.abs(b.l-q.c));k++}const aL=k?a/k:0;
    let sl=pd.pl-d*px*.0015;if(aL&&Math.abs(px-sl)<.5*aL)sl=px-d*.5*aL;sl=eFslAdj(bt.fsl,d,px,sl,pd.stop,pd.aH);
    st.pend=null;eOpenBot(bt,tf,st,{side:d,wave:pd.wave,tp:pd.tp},px,sl,pd.dev,kr,pd.tg+' ✓ '+tfName(L0)+'-Bestätigung,');return true}}
  H.push(d>0?x.h:x.l);if(H.length>6)H.shift()}
 if(now>pd.end)return drop('keine Bestätigung auf '+tfName(L0)+' in 3 Kerzen');
 if(ch)st.last=pd.tg+` – wartet auf Bestätigung (${tfName(L0)}) · ${pd.n||0}/${Math.round(3*TFMS[tf]/ms)} Kerzen`;return ch}
  function eView(zA,cfg,dev){const n=zA.length;if(n<3)return null;const pv=zA[n-1];if(!pv.prov)return null;const zc=zA.slice(0,-1),hyp=zc.concat([{...pv,prov:false}]);
 const all={...cfg,waves:{'1':true,'3':true,'5':true,A:true,C:true},dir:'both'},m=eMatch(hyp,all),mr=eMatch(hyp,cfg),hi=pv.t>0,trig=hi?pv.p*(1-dev):pv.p*(1+dev);
 const conf=`${hi?'Hoch':'Tief'} ${fmt(pv.p)} bestätigt sich ${hi?'unter':'über'} ${fmt(trig)}`;
 if(mr){const nm=mr.names[mr.names.length-1];return{k:'m'+mr.wave+mr.side+nm,txt:`läuft Welle ${nm} · ${conf} → <b>${WNAME[mr.wave]} ${mr.side>0?'Long':'Short'}</b> ✓`}}
 if(m){const nm=m.names[m.names.length-1];return{k:'x'+m.wave+m.side+nm,txt:`läuft Welle ${nm} · ${conf} → ${WNAME[m.wave]} ${m.side>0?'Long':'Short'} <span class="warn">✗ nicht eingestellt</span>`}}
 const lp=zc[zc.length-1];return{k:'n'+(hi?1:-1),txt:`${hi?'Anstieg':'Rückgang'} seit ${fmt(lp.p)} läuft – an seinem Ende entsteht kein Handelssignal, der Bot wartet auf den nächsten Wellenpunkt danach`}}
  function eBotTick(onClose){let ch=false;
 AC.bots.filter(bt=>bt.type==='elliott'&&bt.state==='run'&&mine(bt)&&!svHold(bt)).forEach(bt=>{eMig(bt);
  const kr=bt.kelly?(bt.kr||kbCalc(bt,botRs(bt),eBotPnl(bt),nowT())):null;
  if(kr&&kr.stop){bt.state='stopped';bt.kStop=kr.why;ch=true;notify('bot','🛑 '+bt.label+' Elliott-Bot gestoppt',bt.kStop);return}
  if(kr&&kr.paused&&bt.kPs!==kr.pauseUntil){bt.kPs=kr.pauseUntil;ch=true;notify('bot','⏸ '+bt.label+': 5 Verluste in Folge',`Der Bot macht 24 Std. Pause – bis ${new Date(kr.pauseUntil).toLocaleString('de-DE',{weekday:'short',hour:'2-digit',minute:'2-digit'})}`)}
  if(kr){if(kr.neg&&!bt.kNeg){bt.kNeg=1;ch=true;notify('bot','🎲 '+bt.label+': Kelly ≤ 0',`Der Bot bringt im Schnitt Verlust – er handelt jetzt nur noch mit dem Minimum ${ff(kr.mn)} %. Einstellungen prüfen.`)}else if(!kr.neg&&bt.kNeg){bt.kNeg=0;ch=true}}
  bt.tfs.forEach(tf=>{const st=bt.st[tf]||(bt.st[tf]={});if(bt.wr){if(wrTick(bt,tf,st,kr,onClose))ch=true;return}if(st.pend&&(!bt.fine||!ELT[tf]||(bt.tfOff||[]).includes(tf)))st.pend=null;if(st.pend&&eFineLive(bt,tf,st,kr))ch=true;
   const live=S.src==='binance'&&!S.full&&tf!==curTf();if(!onClose&&!live)return;
   const B=tfBars(tf);if(!B||B.length<30)return;if(st.sh){const k0=(st.shs||[]).length;shTick(st,B);if((st.shs||[]).length!==k0)ch=true}const dev=bt.dev||st.dev||(st.dev=devOf(B));
   const zA=zigzag(B,dev),z=zA.filter(p=>!p.prov);{const v=eView(zA,eTfCfg(bt,tf),dev);if(v){if(!st.view||st.view.k!==v.k)ch=true;st.view=v}else if(st.view){st.view=null;ch=true}}
   if(z.length<3)return;const lp=z[z.length-1],lt=B[lp.i].t;if(st.lastT===lt)return;const first=st.lastT==null;st.lastT=lt;ch=true;
   if(first&&bt.skipFirst)return;
   const m=eMatch(z,eTfCfg(bt,tf));if(!m)return;st.match={pts:z.slice(-m.len).map(q=>({t:B[q.i].t,p:q.p})),names:m.names,wave:m.wave,side:m.side};
   const tg=`${tfName(tf)}: ${WNAME[m.wave]} ${m.side>0?'Long':'Short'}`;
   if((bt.tfOff||[]).includes(tf)){st.last=tg+' – ⏸ Zeiteinheit aus';return}
   if(bt.htf&&htfTrend(B,tf==='5m'?12:4)!==m.side){st.last=tg+' – gefiltert (Trend höhere ZE)';return}
   if(bt.ud){const u=(S.ud||{})[tf];if(u&&u.d&&u.d===m.side){st.last=tg+` – gefiltert (USDT.D ${u.d>0?'steigt → kein Long':'fällt → kein Short'})`;return}}
   if(st.sh&&st.sh.d!==m.side)shEnd(st,st.sh.d*(lastP()-st.sh.e)/st.sh.r,B[B.length-1].t);
   AC.pos.filter(p=>p.bot===bt.id&&p.btf===tf&&p.dir!==m.side).forEach(p=>closePart(p,lastP(),p.qty,'Signalwechsel'));
   if(AC.pos.some(p=>p.bot===bt.id&&p.btf===tf)){st.last=tg+' – Position läuft bereits';return}
   if(st.pend){st.pend=null}
   const px=lastP(),sl=m.stop*(1-m.side*.0015);if(m.side*(px-sl)<=0){st.last=tg+' – verworfen (Kurs schon hinter Stop)';return}
   const dist=Math.abs(px-sl)/px,lev=Math.max(1,Math.min(bt.lev,Math.floor(.9/(dist+.006))));
   const tps=bt.tp&&m.side*(m.tp-px)>0?[{p:m.tp,pct:50},{p:px+m.side*Math.abs(m.tp-px)*6,pct:50}]:[];
    if(tps.length&&bt.tp1r!==false){const r1=Math.abs(px-sl);if(Math.abs(tps[0].p-px)<r1){tps[0].p=px+m.side*r1;if(Math.abs(tps[1].p-px)<2*r1)tps[1].p=px+m.side*2*r1}}
   if(bt.sf){const w=String(m.wave),sp=st.sp||(st.sp={}),f=sfStat(bt,tf,st,w),nm=`${WNAME[w]} auf ${tfName(tf)}`;
    if(!sp[w]&&f.n>=30&&f.avg<-.1){const act=bt.tfs.reduce((c,t)=>{const W=(bt.wtf&&bt.wtf[t])||bt.waves;return c+Object.keys(W).filter(k=>W[k]&&!((bt.st[t]||{}).sp||{})[k]).length},0);if(act>1){sp[w]={t:B[B.length-1].t,n:f.n,avg:+f.avg.toFixed(2)};notify('bot','🧹 '+bt.label+': '+nm+' pausiert',`${f.n} Trades, Ø ${fR(f.avg)} – das Signal wird nur noch beobachtet`)}}
    else if(sp[w]&&f.sh>=5&&f.avg>0){delete sp[w];notify('bot','🧹 '+bt.label+': '+nm+' wieder aktiv',`Beobachtet zuletzt Ø ${fR(f.avg)} – der Bot handelt das Signal wieder`)}
    if(sp[w]){if(!st.sh)st.sh={w,d:m.side,e:px,sl,r:Math.abs(px-sl),tp:tps.length?tps[0].p:null,t:B[B.length-1].t,tc:B[B.length-1].t};st.last=tg+' – 🧹 pausiert (nur beobachtet)';return}}
   if(bt.fine&&ELT[tf]){const t0=Math.min(B[B.length-1].t+TFMS[tf],nowT()),aH=eInd(B).atr[B.length-1]||0;st.pend={side:m.side,stop:m.stop,tp:m.tp,wave:m.wave,dev,tg,t0,end:t0+3*TFMS[tf],aH};st.last=tg+` – wartet auf Bestätigung (${tfName(ELT[tf])})`;return}
   eOpenBot(bt,tf,st,m,px,sl,dev,kr,tg)})});
 return ch}
  const BGF=['sym','tf','bars','tfms','tfData','custom','src','full'];
  function laCtx(e,B,fn){const sv={};const F=[...BGF,'devAuto','dev','bg'];F.forEach(k=>sv[k]=S[k]);
 Object.assign(S,{sym:e.sym,tf:e.tf,bars:B,tfms:TFMS[e.tf]||S.tfms,tfData:{},custom:null,src:e.src,full:false,bg:true,devAuto:e.devAuto,dev:e.dev});try{return fn()}finally{F.forEach(k=>S[k]=sv[k])}}
  function autoCompute(B,o){const out=[],found=[];const R=o.ew?ewaFind(B):null;
 const put=(c,alt)=>{const d={type:c.type,auto:true,pts:c.pts.map(q=>({i:q.i,p:q.p})),q:c.score,g:c.g,st:c.status,lvl:c.dev};if(alt)d.alt=true;out.push(d);
  if(c.imp&&!alt)out.push({type:'ew',auto:true,pts:c.imp.map(q=>({i:q.i,p:q.p})),q:c.score,g:c.g,st:'Impuls 1–5 (fertig)',lvl:c.dev,sub:true})};
 if(R&&R.best){put(R.best,false);found.push(`${R.best.status} (${R.best.score} %)`);if(R.alt){put(R.alt,true);found.push(`Alternative: ${R.alt.status} (${R.alt.score} %)`)}}
 let k=null;if(o.sk){k=skFind(B);if(k){out.push({type:'sk',auto:true,pts:k.pts.map(q=>({i:q.i,p:q.p})),q:k.score,g:k.g,st:'SK-Setup',lvl:k.dev});found.push(`SK ${k.score} %`)}}
 return{draws:out,found,R,k}}
  function laConf(o,c,B){if(o.inv==null)return o;const k=c.pts.map(q=>q.p).lastIndexOf(o.inv);if(k<0)return o;const i=c.pts[k].i,dv=c.dev>0?c.dev:.01;let ok=false;
 for(let j=i+1;j<B.length;j++){if(o.invUp?B[j].l<=o.inv*(1-dv):B[j].h>=o.inv*(1+dv)){ok=true;break}}
 if(!ok){o.inv=null;o.invWait=true}return o}
  const UDC=['BTCUSDT','ETHUSDT','XRPUSDT','BNBUSDT','SOLUSDT','DOGEUSDT','TRXUSDT','ADAUSDT','LINKUSDT','AVAXUSDT'];
  const UD0={s:[19.95e6,120.7e6,60e9,139e6,540e6,150e9,94.7e9,36.5e9,680e6,422e6],usdt:185e9,stab:260e9,total:0,k:1.15};
  function udBuild(sup,L){sup=sup&&sup.s&&sup.s.length===L.length?sup:UD0;const m=new Map();L.forEach((B,j)=>(B||[]).forEach(b=>{let r=m.get(b.t);if(!r)m.set(b.t,r=[]);r[j]=b}));
 const ts=[...m.keys()].sort((a,b)=>a-b).filter(t=>{const r=m.get(t);return L.every((_,j)=>r[j])});if(!ts.length)return[];
 const cap=(r,f)=>r.reduce((a,b,j)=>a+sup.s[j]*b[f],0);let k=sup.total>0?(sup.total-sup.stab)/cap(m.get(ts[ts.length-1]),'c'):0;if(!(k>.8&&k<3))k=sup.k||1.15;
 const D=x=>sup.usdt/(k*x+sup.stab)*100;return ts.map(t=>{const r=m.get(t);return{t,o:D(cap(r,'o')),h:D(cap(r,'l')),l:D(cap(r,'h')),c:D(cap(r,'c')),v:0}})}
  function udDir(B,tf){if(!B||B.length<80)return{d:0,why:'zu wenig Daten'};B=B.slice(-400);
 const res=laCtx({sym:'USDT.D',tf,src:'calc',devAuto:true,dev:null},B,()=>autoCompute(B,{ew:true,sk:true}));
 const c=res.R&&res.R.best?laInfo(res.R.best,B):null,k=res.k?laInfo(res.k,B,'sk'):null;
 const d1=c&&!c.dead&&c.q>=35&&c.tgt!=null?(c.tgtUp?1:-1):0,d2=k&&!k.dead&&k.q>=50&&k.tgt!=null?(k.tgtUp?1:-1):0,d=d1&&d2?(d1===d2?d1:0):(d1||d2);
 const w=v=>v>0?'steigt':'fällt';return{d,why:[d1?`Welle (${c.st}) ${w(d1)}`:'',d2?`SK ${w(d2)}`:''].filter(Boolean).join(' · ')||'keine klare Zählung',t:B[B.length-1].t}}
  function laInfo(c,B,kind){const o=laInfo0(c,B,kind);o.dir=laDir(o);return laConf(o,c,B)}
  function laInfo0(c,B,kind){const P=c.pts.map(q=>q.p),T=c.pts.map(q=>B[q.i]?B[q.i].t:null),n=P.length,o={type:kind==='sk'?'sk':c.type,st:kind==='sk'?'SK-Setup':c.status,q:c.score,t0:T[0],n,inv:null,invUp:false,tgt:null,tgtUp:false,tl:''};
 if(kind==='sk'){const d=Math.sign(P[1]-P[0]);o.inv=P[0];o.invUp=d<0;o.tgt=P[2]+(P[1]-P[0]);o.tgtUp=d>0;o.tl='SK-Ziel';return o}
 const d=Math.sign(P[1]-P[0])||1,w1=Math.abs(P[1]-P[0]);
 if(c.type==='ew'){if(n<=3){o.inv=P[0];o.invUp=d<0;o.tgt=P[2]+d*w1*1.618;o.tgtUp=d>0;o.tl='Ziel Welle 3'}
  else if(n<=5){o.inv=P[1];o.invUp=d<0;if(n===5){o.tgt=P[4]+d*w1;o.tgtUp=d>0;o.tl='Ziel Welle 5'}}
  else{o.inv=P[5];o.invUp=d>0;o.tgt=retr(P[0],P[5],.382);o.tgtUp=d<0;o.tl='Korrekturziel 38,2 %'}}
 else if(c.type==='abc'){const dA=Math.sign(P[1]-P[0]);if(n>=4){o.inv=P[3];o.invUp=dA>0}else if(n===3){o.tgt=P[2]+dA*Math.abs(P[1]-P[0]);o.tgtUp=dA>0;o.tl='Ziel Welle C'}}
 return o}
  function laNew(R,k,B){return{cur:R&&R.best?laInfo(R.best,B):{none:true},skc:k?laInfo(k,B,'sk'):null}}
  function laApply(e,B,draws){draws.forEach(d=>d.pts.forEach(q=>{q.t=B[q.i]?B[q.i].t:null}));
 const merge=arr=>{const hid=new Set(arr.filter(d=>d.auto&&d.hidden).map(d=>d.type+(d.alt?'*':'')));draws.forEach(d=>{if(hid.has(d.type+(d.alt?'*':'')))d.hidden=true});return arr.filter(d=>!d.auto).concat(draws)};
 if(laIsOpen(e)){S.drawings=merge(S.drawings);save();req();if($('#sheet')&&$('#sheet').classList.contains('open'))renderSheet()}
 else{const k='wdesk_'+(e.src==='binance'?'live_':'')+e.sym+'_'+e.tf;store(k,merge(store(k)||[]))}}
  /* Meldungen der Live-Analyse: laDir = Richtung (1 auf, -1 ab, 0 offen), laTxt = Text mit Richtung, laKey = „was gilt gerade“.
     e.ann = zuletzt gemeldeter Stand, e.pend = Wechsel, der noch eine zweite Kerze halten muss, e.skA = gemeldete SK-Setups */
  function laDir(c){return!c||c.none?0:c.dir!=null?c.dir:c.tgt!=null?(c.tgtUp?1:-1):c.inv!=null?(c.invUp?-1:1):0}
  function laTxt(c){const u=laDir(c),st=c&&c.st||'';if(!u)return st;const w=u>0?'Long':'Short';if(/Welle [35] (erwartet|läuft)/.test(st))return st.replace(/Welle ([35]) (erwartet|läuft)/,`Welle $1 ${w} $2`);return c.type==='sk'?st+' '+w:st.trim()+(u>0?' (aufwärts)':' (abwärts)')}
  function laKey(c){return!c||c.none||c.q<35?'none':c.st+'|'+laDir(c)}
  function laNear(a,b){return!!a&&!!b&&a.tgt!=null&&b.tgt!=null&&laDir(a)===laDir(b)&&Math.abs(a.tgt/b.tgt-1)<.003}
  function laInit(e){e.ann=e.cur&&e.cur.dead?{k:'x',s:''}:{k:laKey(e.cur),s:laTxt(e.cur)};e.pend=null;e.skA=e.skc&&e.skc.q>=50?[{tgt:e.skc.tgt,dir:laDir(e.skc),t:e.lastT||0}]:[]}
  function laProc(e,B,msgs){const L=B.length-1;if(L<60)return;const nm=`${e.sym.replace(/\/USDT?$/,'')} ${e.tf}`,add=(title,body)=>{msgs.push({e,title:`🔴 ${nm}: ${title}`,body,short:`${nm} – ${title}`});e.hist.unshift({t:Date.now(),m:title+(body?' · '+body:'')});if(e.hist.length>30)e.hist.length=30};
 let hi=-Infinity,lo=Infinity;for(let i=L;i>=0&&(i===L||B[i].t>=(e.chkT||B[L].t));i--){const b=B[i];if(b.t===e.chkT&&e.bH!=null){if(b.h>e.bH)hi=Math.max(hi,b.h);if(b.l<e.bL)lo=Math.min(lo,b.l)}else{hi=Math.max(hi,b.h);lo=Math.min(lo,b.l)}}e.chkT=B[L].t;e.bH=B[L].h;e.bL=B[L].l;
 const closedT=B[L-1].t;let rerun=e.lastT!==closedT;
 const chk=(c,lab)=>{if(!c||c.none)return;if(!c.dead&&c.inv!=null&&(c.invUp?hi>c.inv:lo<c.inv)){c.dead=true;rerun=true;add(`${lab} ungültig`,`${laTxt(c)} – Marke ${fmt(c.inv)} gebrochen`)}
  if(!c.hit&&!c.dead&&c.tgt!=null&&(c.tgtUp?hi>=c.tgt:lo<=c.tgt)){c.hit=true;add(`${c.tl} erreicht`,`${fmt(c.tgt)} · ${laTxt(c)}`)}};
 if(!e.ann&&e.cur)laInit(e);
 chk(e.cur,'Zählung');chk(e.skc,'SK-Setup');if(e.cur&&e.cur.dead){e.ann={k:'x',s:''};e.pend=null}e.ts=Date.now();if(!rerun)return;
 const res=laCtx(e,B,()=>autoCompute(B,{ew:e.ew,sk:e.sk})),nw=laNew(res.R,res.k,B);e.lastT=closedT;
 if(e.ew){const o=e.cur,n=nw.cur,K=laKey(n),A=e.ann,same=!!o&&!o.none&&!n.none&&o.type===n.type&&o.t0===n.t0,say=()=>{e.ann={k:K,s:laTxt(n)};e.pend=null};
  if(same?o.hit:o&&o.hit&&laKey(o)===K&&laNear(o,n))n.hit=true;
  if(!A){if(K!=='none')add('neue Zählung',`${laTxt(n)} · ${n.q} %`);say()}
  else if(K===A.k)e.pend=null; // gleiche Welle, gleiche Richtung → still
  else if(K==='none'&&A.k==='x')say(); // „ungültig“ wurde schon gemeldet
  else if(same&&K!=='none'&&laKey(o)===A.k){add(laTxt(n),`${n.q} %${n.tgt!=null?' · '+n.tl+' '+fmt(n.tgt):''}`);say()} // dieselbe Zählung läuft weiter
  else if(!e.pend||e.pend.k!==K)e.pend={k:K,t:closedT}; // Wechsel muss eine zweite Kerze halten
  else if(closedT>e.pend.t){if(K==='none')add('keine starke Zählung mehr','Analyse läuft weiter');
   else if(A.k==='x'||A.k==='none')add('neue Zählung',`${laTxt(n)} · ${n.q} %`);
   else add('Zählung gewechselt',`${laTxt(n)} · ${n.q} % (vorher: ${A.s})`);say()}
  e.cur=n}
 if(e.sk){const o=e.skc,n=nw.skc;if(n&&o&&o.hit&&(o.t0===n.t0||laNear(o,n)))n.hit=true;
  if(n&&n.q>=50){const ms=B[L].t-B[L-1].t,SA=(e.skA||[]).filter(x=>closedT-x.t<=24*ms),old=SA.find(x=>laNear(x,n));
   if(old)old.t=closedT;else{if(!o||o.t0!==n.t0)add('neues SK-Setup '+(laDir(n)>0?'Long':'Short'),`${n.q} % · Ziel ${fmt(n.tgt)}`);SA.push({tgt:n.tgt,dir:laDir(n),t:closedT})}
   e.skA=SA.slice(-12)}
  e.skc=n}
 laApply(e,B,res.draws)}
  function eBotPnl(bt){return AC.hist.filter(t=>t.bot===bt.id).reduce((s,t)=>s+t.pnl,0)}
  function botDayHit(){const mx=+AC.gdb||0;if(!(mx>0))return null;const d0=new Date();d0.setHours(0,0,0,0);const T=AC.hist.filter(t=>!t.replay&&!t.ex&&t.t1>=d0.getTime()),pl=T.filter(t=>t.bot!=null).reduce((x,t)=>x+t.pnl,0),base=AC.bal-T.reduce((x,t)=>x+t.pnl,0),pc=base>0?pl/base*100:0;return pc<=-mx?{pc,mx,d:d0.getTime()}:null}
  function kAdj(a){const n=a.length;if(!n)return{n:0,W:0,R:0,aw:0,al:0,k:null,shr:0,adj:null};const wt=a.map((_,i)=>Math.pow(.5,(n-1-i)/50)),sw=wt.reduce((x,y)=>x+y,0);let ww=0,swR=0,wl=0,slR=0;a.forEach((t,i)=>{if(t.R>0){ww+=wt[i];swR+=wt[i]*t.R}else{wl+=wt[i];slR+=wt[i]*Math.abs(t.R)}});
 const W=ww/sw,aw=ww?swR/ww:0,al=wl?slR/wl:0,R=al>0?aw/al:(aw>0?9:0),k=R>0?W-(1-W)/R:-1,shr=n/(n+30);return{n,W,R,aw,al,k,shr,adj:k/2*shr*100}}
  function kbCalc(bt,rs,P,now){const k=bt.kc||{},auto=!!k.auto,warm=+k.warm||.5,mn=+k.min||.25,stp=+k.stop||50,bud=+k.budget||0;
 const a=(rs||[]).filter(t=>t&&t.R!==null&&isFinite(t.R)).sort((x,y)=>(x.t1||0)-(y.t1||0)).slice(-300),n=a.length,K=kAdj(a);
 const mx=auto?Math.min(2,.5+n*.015):Math.max(mn,+k.max||2),warmup=n<20,neg=!warmup&&K.adj<=0;
 let pct=warmup?warm:neg?mn:Math.min(mx,Math.max(mn,K.adj));
 const bal=bud+((+P||0)-(+k.pnl0||0)),dd=bud>0?(bud-bal)/bud:0,brake=!auto?1:dd>=.3?.25:dd>=.2?.5:dd>=.1?.75:1;pct=Math.max(auto?.1:0,pct*brake);
 const base=Math.max(0,Math.min(bud,bal)),usd=base*pct/100;
 let streak=0;for(let i=n-1;i>=0&&a[i].R<=0;i--)streak++;const pauseUntil=auto&&streak>=5?(a[n-1].t1||0)+864e5:0,paused=!!now&&pauseUntil>now;
 let dead=false;if(auto&&n>=30){dead=true;for(let j=0;j<10;j++)if(!(kAdj(a.slice(0,n-j)).adj<=0)){dead=false;break}}
 const low=bud>0&&bal<bud*stp/100,stop=low||dead,why=low?`Not-Stopp: Bot-Guthaben ${money(bal)} unter ${ff(stp)} % vom Budget (${money(bud)})`:dead?'Gestoppt: Kelly seit 10 Trades ≤ 0 – der Bot bringt im Schnitt Verlust':'';
 return{n,W:K.W,R:K.R,aw:K.aw,al:K.al,k:K.k,shr:K.shr,adj:K.adj,pct,warmup,neg,capped:!warmup&&!neg&&K.adj>mx,floor:!warmup&&!neg&&K.adj<mn,bal,base,usd,stop,why,dead,wd:+k.wd||0,bud,warm,mn,mx,stp,auto,brake,dd,streak,pauseUntil,paused}}
  function botRs(bt){return bt.krs||AC.hist.filter(t=>t.bot===bt.id&&!t.replay)}
  function sfStat(bt,tf,st,w){const real=botRs(bt).filter(t=>t.tf===tf&&String(t.wave)===String(w)&&t.R!==null&&isFinite(t.R)).map(t=>({R:t.R,t1:t.t1||0})),sh=(st.shs||[]).filter(x=>x.w===String(w));
 const a=real.concat(sh).sort((x,y)=>x.t1-y.t1).slice(-30);return{n:a.length,avg:a.length?a.reduce((s,x)=>s+x.R,0)/a.length:0,sh:sh.length}}
  function shEnd(st,R,t){(st.shs=st.shs||[]).push({w:st.sh.w,R:+R.toFixed(3),t1:t});if(st.shs.length>60)st.shs.splice(0,st.shs.length-60);st.sh=null}
  function shTick(st,B){const h=st.sh;if(!h||!B||!B.length)return;for(const b of B){if(b.t<=h.tc)continue;h.tc=b.t;const sl=h.d>0?b.l<=h.sl:b.h>=h.sl,tp=h.tp&&(h.d>0?b.h>=h.tp:b.l<=h.tp);if(sl){shEnd(st,-1,b.t);return}if(tp){shEnd(st,.5*Math.abs(h.tp-h.e)/h.r,b.t);return}}
 const L=B[B.length-1],step=B.length>1?B[1].t-B[0].t:0;if(step&&L.t-h.t>200*step)shEnd(st,h.d*(L.c-h.e)/h.r,L.t)}
  function eInd(B){const ik=B.length+'|'+(B.length?B[B.length-1].t+'|'+B[B.length-1].c:'');if(B._ind&&B._ind.k===ik)return B._ind;const N=B.length,atr=Array(N).fill(null),rsi=Array(N).fill(null),vs=Array(N).fill(null),ap=Array(N).fill(null);let a=0,g=0,l=0,sv=0;const hv=B.some(b=>b.v>0);
 for(let i=1;i<N;i++){const b=B[i],p=B[i-1],t=Math.max(b.h-b.l,Math.abs(b.h-p.c),Math.abs(b.l-p.c)),ch=b.c-p.c;
  if(i<=14){a+=t;g+=Math.max(ch,0);l+=Math.max(-ch,0);if(i===14){a/=14;g/=14;l/=14;atr[i]=a;rsi[i]=l?100-100/(1+g/l):100}}
  else{a=(a*13+t)/14;g=(g*13+Math.max(ch,0))/14;l=(l*13+Math.max(-ch,0))/14;atr[i]=a;rsi[i]=l?100-100/(1+g/l):100}
  if(hv){sv+=b.v||0;if(i>=21)sv-=B[i-20].v||0;if(i>=20)vs[i]=sv/20}
  if(atr[i]!=null&&i>=60){let n=0,k=0;for(let j=Math.max(15,i-99);j<=i;j++){if(atr[j]!=null){n++;if(atr[j]<=atr[i])k++}}ap[i]=k/n}}
 return B._ind={k:ik,atr,rsi,vs,ap,hv}}
  function eFslAdj(mode,d,e,sl,stopW,aH){if(mode==='mittel'&&aH>0&&Math.abs(e-sl)<aH)return e-d*aH;if(mode==='weit'&&stopW>0){const w=stopW*(1-d*.0015);if(d*(e-w)>0&&d*(sl-w)>0)return w}return sl}
  async function mkData(get,base){const S=base+'USDT',H=36e5,hr=t=>Math.floor(+t/H)*H,cg=u=>get(u).catch(()=>null),BF='https://fapi.binance.com',BY='https://api.bybit.com/v5/market/',OK='https://www.okx.com/api/v5/';
 const [bk,yk,boi,bt,bpi,bgl,bs,yoi,ytk,yar,ooi,ots,otc,ofr]=await Promise.all([cg(`${BF}/fapi/v1/klines?symbol=${S}&interval=1h&limit=73`),cg(`${BY}kline?category=linear&symbol=${S}&interval=60&limit=73`),cg(`${BF}/futures/data/openInterestHist?symbol=${S}&period=1h&limit=73`),cg(`${BF}/futures/data/takerlongshortRatio?symbol=${S}&period=1h&limit=73`),cg(`${BF}/fapi/v1/premiumIndex?symbol=${S}`),cg(`${BF}/futures/data/globalLongShortAccountRatio?symbol=${S}&period=1h&limit=1`),cg(`https://api.binance.com/api/v3/klines?symbol=${S}&interval=1h&limit=73`),cg(`${BY}open-interest?category=linear&symbol=${S}&intervalTime=1h&limit=73`),cg(`${BY}tickers?category=linear&symbol=${S}`),cg(`${BY}account-ratio?category=linear&symbol=${S}&period=1h&limit=1`),cg(`${OK}rubik/stat/contracts/open-interest-volume?ccy=${base}&period=1H`),cg(`${OK}rubik/stat/taker-volume?ccy=${base}&instType=SPOT&period=1H`),cg(`${OK}rubik/stat/taker-volume-contract?instId=${base}-USDT-SWAP&period=1H&unit=0`),cg(`${OK}public/funding-rate?instId=${base}-USDT-SWAP`)]);
 const okA=j=>j&&j.code==='0'&&Array.isArray(j.data)?j.data:[],byL=j=>j&&j.result&&Array.isArray(j.result.list)?j.result.list:[],P={};
 if(Array.isArray(bk)&&bk.length)bk.forEach(k=>P[hr(k[0])]=+k[4]);else byL(yk).forEach(k=>P[hr(k[0])]=+k[4]);
 const hs=Object.keys(P).map(Number).sort((a,b)=>a-b).slice(-72);if(hs.length<5)return{base,t:Date.now(),err:'Keine Kursdaten für '+S+' (gibt es den Coin als Futures?)'};
 const pxAt=h=>{let v=null;for(const x of hs){if(x>h)break;v=P[x]}return v!=null?v:P[hs[0]]},ff1=(m)=>{const ks=Object.keys(m).map(Number).sort((a,b)=>a-b);if(!ks.length)return null;let i=0,v=null;return hs.map(h=>{while(i<ks.length&&ks[i]<=h){v=m[ks[i]];i++}return v!=null?v:m[ks[0]]})};
 const cover=m=>hs.filter(h=>m[h]!=null).length>=hs.length*.6;
 // Open Interest (in Coins)
 const oiS={},mB={},mY={},mO={};if(Array.isArray(boi))boi.forEach(x=>mB[hr(x.timestamp)]=+x.sumOpenInterest);byL(yoi).forEach(x=>mY[hr(x.timestamp)]=+x.openInterest);okA(ooi).forEach(x=>{const h=hr(x[0]);if(h>=hs[0]-H)mO[h]=+x[1]/pxAt(h)});
 [['Binance',mB],['Bybit',mY],['OKX',mO]].forEach(([n,m])=>{if(cover(m))oiS[n]=ff1(m)});const oiN=Object.keys(oiS),oi=oiN.length?hs.map((h,i)=>oiN.reduce((a,n)=>a+(oiS[n][i]||0),0)):null;
 // Kaufdruck (Taker) in Coins
 const fB={},fO={},sB={},sO={};if(Array.isArray(bt))bt.forEach(x=>fB[hr(x.timestamp)]=[+x.buyVol,+x.sellVol]);if(Array.isArray(bs))bs.forEach(k=>sB[hr(k[0])]=[+k[9],+k[5]-+k[9]]);okA(otc).forEach(x=>fO[hr(x[0])]=[+x[2],+x[1]]);okA(ots).forEach(x=>sO[hr(x[0])]=[+x[2],+x[1]]);
 let ref=null;{const v=hs.map(h=>fB[h]).filter(Boolean);if(v.length)ref=v.reduce((a,x)=>a+x[0]+x[1],0)/v.length;else{const t=byL(ytk)[0];if(t&&+t.volume24h>0)ref=+t.volume24h/24}}
 const fix=m=>{if(!ref)return;const v=hs.map(h=>m[h]).filter(Boolean);if(!v.length)return;const avg=v.reduce((a,x)=>a+x[0]+x[1],0)/v.length;if(avg>ref*30)for(const h in m){const p=pxAt(+h);m[h]=[m[h][0]/p,m[h][1]/p]}};fix(fO);fix(sO);
 const tk=(L)=>{const use=L.filter(([,m])=>hs.filter(h=>m[h]).length>=hs.length*.5);if(!use.length)return null;return{src:use.map(x=>x[0]),b:hs.map(h=>use.reduce((a,[,m])=>a+(m[h]?m[h][0]:0),0)),s:hs.map(h=>use.reduce((a,[,m])=>a+(m[h]?m[h][1]:0),0))}};
 const fu=tk([['Binance',fB],['OKX',fO]]),sp=tk([['Binance',sB],['OKX',sO]]);
 // Funding (pro Abrechnung, in %)
 const fr={};if(bpi&&bpi.lastFundingRate!=null&&isFinite(+bpi.lastFundingRate))fr.Binance=+bpi.lastFundingRate*100;{const t=byL(ytk)[0];if(t&&t.fundingRate!==''&&t.fundingRate!=null)fr.Bybit=+t.fundingRate*100}{const o=okA(ofr)[0];if(o&&o.fundingRate)fr.OKX=+o.fundingRate*100}
 let m=null,mSrc=null;if(Array.isArray(bgl)&&bgl.length){m=+bgl[bgl.length-1].longAccount;mSrc='Binance'}else{const y=byL(yar)[0];if(y){m=+y.buyRatio;mSrc='Bybit'}}
 return{base,t:Date.now(),hs,px:hs.map(h=>P[h]),oi,oiN,fu,sp,fr,m,mSrc}}
  function mkScore(D){if(!D||D.err||!D.hs)return null;const n=D.hs.length,k=Math.min(24,n-1),ch=a=>a&&a[n-1-k]?(a[n-1]/a[n-1-k]-1)*100:null,sh=T=>{if(!T)return null;let b=0,s=0;for(let i=n-24<0?0:n-24;i<n;i++){b+=T.b[i];s+=T.s[i]}return b+s>0?b/(b+s):null};
 const F=Object.values(D.fr||{}),x={pc:ch(D.px),oic:ch(D.oi),fr:F.length?F.reduce((a,v)=>a+v,0)/F.length:null,sp:sh(D.sp),fu:sh(D.fu),m:D.m},W=[],p=v=>(v>0?'+':'')+v.toFixed(1).replace('.',',')+' %',q=v=>Math.round(v*100)+' %';
 if(x.fr!=null){if(x.fr<-.005)W.push({d:1,t:'Funding negativ – Shorts zahlen'});else if(x.fr>.03)W.push({d:-1,t:'Funding hoch – Longs zahlen viel (überfüllt)'});else W.push({d:0,t:'Funding normal'})}
 if(x.pc!=null&&x.oic!=null){const P=x.pc,O=x.oic;if(P<=-1&&O>=3)W.push({d:1,t:`Kurs ${p(P)}, Open Interest ${p(O)} – viele neue Shorts (Squeeze-Gefahr nach oben)`});
  else if(P>=1&&O>=3)W.push(x.fr!=null&&x.fr>.02?{d:-1,t:`Kurs ${p(P)}, Open Interest ${p(O)}, Funding hoch – Longs drängen rein (Long-Squeeze-Gefahr)`}:{d:1,t:`Kurs ${p(P)} mit neuem Geld (Open Interest ${p(O)}) – Anstieg ist stark`});
  else if(P<=-1&&O<=-3)W.push({d:-1,t:`Kurs ${p(P)}, Open Interest ${p(O)} – Longs geben auf (Ausverkauf)`});
  else if(P>=1&&O<=-3)W.push({d:0,t:`Kurs ${p(P)}, Open Interest ${p(O)} – Shorts schließen, wenig neues Geld`});
  else W.push({d:0,t:`Open Interest ${p(O)} in 24 Std. – keine starke Bewegung`})}
 if(x.sp!=null){if(x.sp>=.52)W.push({d:1,t:`Spot kauft (${q(x.sp)} Käufe) – echte Nachfrage`});else if(x.sp<=.48)W.push({d:-1,t:`Spot verkauft (${q(1-x.sp)} Verkäufe)`});else W.push({d:0,t:'Spot ausgeglichen'})}
 if(x.sp!=null&&x.fu!=null){if(x.sp>=.5&&x.fu<=.48)W.push({d:1,t:'Spot kauft, Futures verkaufen – oft ein Boden'});else if(x.sp<=.5&&x.fu>=.52)W.push({d:-1,t:'Futures kaufen, Spot verkauft – Anstieg nur mit Hebel'})}
 if(x.m!=null){if(x.m>=.7)W.push({d:-1,t:`Masse sehr Long (${q(x.m)})`});else if(x.m<=.4)W.push({d:1,t:`Masse sehr Short (${q(x.m)} Long)`});else W.push({d:0,t:`Masse normal (${q(x.m)} Long)`})}
 const s=W.reduce((a,w)=>a+w.d,0);return{s,L:s>=2?'g':s<=-1?'r':'y',S:s<=-2?'g':s>=1?'r':'y',why:W,x}}
  // ---- Ende Code aus der App ----
  return { S, AC, onPrice, eBotTick, TFMS, laProc, kbCalc, udBuild, udDir, mkData, mkScore, zigzag, eMatch, devOf, rsiA };
}
const jp = v => { try { return typeof v === 'string' ? JSON.parse(v) : (v || null); } catch (_) { return null; } };
const ITV = { '1m': ['1', '1m', '1m'], '5m': ['5', '5m', '5m'], '15m': ['15', '15m', '15m'], '1h': ['60', '1h', '1H'], '4h': ['240', '4h', '4H'], '1D': ['D', '1d', '1Dutc'] };
// Kerzen (aufsteigend, {t,o,h,l,c,v}); gleiche Quelle wie die App, mit Ersatzquellen
// Kursdaten ebenfalls über den Europa-Baustein (Fallback: direkt)
let KENV = null;
// Kurse lesen: höchstens KTMO warten, dann nächste Quelle bzw. nächste Minute. Sonst hält eine hängende Abfrage den ganzen Bot-Lauf
// (und damit auch Hand-Orders) auf. Nur für Lese-Abfragen – Orders laufen über bybit() und werden nie abgebrochen.
const KTMO = 4000, isTmo = e => !!e && (e.tmo || e.name === 'TimeoutError');
async function kFetch(url) { if (KENV && KENV.BYEU) { try { const x = await bxFetch(KENV, url, {}, KTMO); return new Response(x.txt, { status: x.status }); } catch (e) { if (isTmo(e)) throw e; } } return fetch(url, { signal: AbortSignal.timeout(KTMO) }); }
async function klines(sym, tf, limit, pref) {
  const [by, bn, ok] = ITV[tf]; const alt = { XAUUSDT: 'PAXGUSDT', XAUTUSDT: 'PAXGUSDT', EURUSDUSDT: 'EURUSDT' }[sym] || sym;
  const row = k => ({ t: +k[0], o: +k[1], h: +k[2], l: +k[3], c: +k[4], v: +k[5] });
  const tries = {
    bybit: async () => { for (const cat of ['linear', 'spot']) { const r = await kFetch(`https://api.bybit.com/v5/market/kline?category=${cat}&symbol=${sym}&interval=${by}&limit=${Math.min(limit, 1000)}`); if (!r.ok) continue; const j = await r.json(); const l = j && j.result && j.result.list; if (Array.isArray(l) && l.length) return l.map(row).reverse(); } return null; }, // Futures, sonst Spot (Paare nur mit Spot)
    'binance-vision': async () => { const r = await kFetch(`https://data-api.binance.vision/api/v3/klines?symbol=${alt}&interval=${bn}&limit=${Math.min(limit, 1000)}`); if (!r.ok) return null; const k = await r.json(); return Array.isArray(k) && k.length ? k.map(row) : null; },
    binance: async () => { const r = await kFetch(`https://api.binance.com/api/v3/klines?symbol=${alt}&interval=${bn}&limit=${Math.min(limit, 1000)}`); if (!r.ok) return null; const k = await r.json(); return Array.isArray(k) && k.length ? k.map(row) : null; },
    okx: async () => { const r = await kFetch(`https://www.okx.com/api/v5/market/candles?instId=${okxId(alt)}&bar=${ok}&limit=${Math.min(limit, 300)}`); if (!r.ok) return null; const j = await r.json(); return j && Array.isArray(j.data) && j.data.length ? j.data.map(row).reverse() : null; },
  };
  const order = pref === 'binance' ? ['binance-vision', 'binance', 'bybit', 'okx'] : ['bybit', 'binance-vision', 'binance', 'okx'];
  const T0 = Date.now(), late = () => Date.now() - T0 > 7000; // zusammen höchstens rund 11 s
  for (const n of order) { if (late()) break; try { const b = await tries[n](); if (b && b.length && b.every(x => isFinite(x.c))) return { bars: b, src: n }; } catch (_) {} }
  // alles ausgefallen (z. B. Silber/Gold/Aktien gibt es nur bei Bybit): Bybit noch 2× mit kurzer Pause
  for (const ms of [800, 1600]) { if (late()) break; await new Promise(r => setTimeout(r, ms)); try { const b = await tries.bybit(); if (b && b.length && b.every(x => isFinite(x.c))) return { bars: b, src: 'bybit' }; } catch (_) {} }
  return { err: 'keine Kursquelle erreichbar' };
}
const ENG_WRITE = 15 * 60e3; // Zwischenstände spätestens alle 15 Min. speichern (KV-Schreiblimit schonen)
// opt: { now, dry, force }
// ---- 📊 USDT.D nachgebaut (wie in der App): Coin-Mengen 1×/Tag von CoinGecko, Richtung je Zeiteinheit 1× pro Kerze ----
const UD_TF = { '5m': 3e5, '15m': 9e5, '1h': 36e5, '4h': 144e5, '1D': 864e5 };
async function udSup(KV) {
  const c = await KV.get('udsup', 'json'); if (c && Date.now() - c.t < 864e5) return c;
  try {
    const G = 'bitcoin,ethereum,ripple,binancecoin,solana,dogecoin,tron,cardano,chainlink,avalanche-2', hd = { headers: { 'Accept': 'application/json', 'User-Agent': 'wellen-desk' }, signal: AbortSignal.timeout(6000) };
    const [mk, gl] = await Promise.all([fetch(`https://api.coingecko.com/api/v3/coins/markets?vs_currency=usd&ids=${G},tether,usd-coin`, hd).then(r => r.json()), fetch('https://api.coingecko.com/api/v3/global', hd).then(r => r.json())]);
    const by = {}; (mk || []).forEach(x => by[x.id] = x); const s = G.split(',').map(id => by[id] ? +by[id].circulating_supply : 0); if (s.some(v => !(v > 0))) throw 0;
    const usdt = +(by.tether || {}).market_cap, stab = usdt + (+(by['usd-coin'] || {}).market_cap || 0), total = +(((gl || {}).data || {}).total_market_cap || {}).usd; if (!(usdt > 0 && total > 0)) throw 0;
    const o = { t: Date.now(), s, usdt, stab, total }; await KV.put('udsup', JSON.stringify(o)); return o;
  } catch (_) { if (c) { c.t = Date.now() - 864e5 + 36e5; await KV.put('udsup', JSON.stringify(c)); } return c || null; } // Fehler: in 1 Std. erneut
}
async function udFor(env, tfs, now, pref) {
  const KV = env.WDESK, out = {}; if (!KV || !tfs.size) return out;
  for (const tf of tfs) {
    const ms = UD_TF[tf]; if (!ms) continue; const per = Math.floor(now / ms) * ms, key = 'ud:' + tf;
    let c = await KV.get(key, 'json'); if (c && c.per === per) { out[tf] = c; continue; }
    try {
      const E = makeEngine({ acct: { bal: 0 }, data: {}, notify: () => {} });
      const sup = await udSup(KV), L = await Promise.all(['BTCUSDT', 'ETHUSDT', 'XRPUSDT', 'BNBUSDT', 'SOLUSDT', 'DOGEUSDT', 'TRXUSDT', 'ADAUSDT', 'LINKUSDT', 'AVAXUSDT'].map(x => klines(x, tf, 1000, pref)));
      if (L.some(r => r.err)) throw new Error('Kurse');
      const B = E.udBuild(sup, L.map(r => r.bars)).filter(b => b.t + ms <= now), r = E.udDir(B, tf);
      c = { per, d: r.d, why: r.why, t: now }; await KV.put(key, JSON.stringify(c)); out[tf] = c;
    } catch (e) { if (c) out[tf] = c; }
  }
  return out;
}
async function engRun(env, opt = {}) {
  const KV = env.WDESK; if (!KV) return { skip: 'nokv' };
  const now = opt.now || Date.now(), t0run = Date.now();
  const head = await KV.get('head', 'json'); if (!head || !head.v) return { skip: 'nosync' };
  const eng = (await KV.get('eng', 'json')) || {};
  if (!opt.dry && !opt.force) {
    const alive = (await KV.get('alive', 'json')) || {};
    if (Object.values(alive).some(t => t && now - t < 4 * 60e3)) return { skip: 'app offen' };
    if (head.dev !== 'server' && now - head.t < 90e3) return { skip: 'frisch' };
  }
  const snap = await KV.get('snap', 'json'); if (!snap || !snap.data) return { skip: 'nosync' };
  if (snap.v !== head.v) return { skip: 'stand' };
  const cfg = jp(snap.data.wdesk_srv) || { on: true }; if (cfg.on === false) return { skip: 'aus', w: eng.w || null };
  const hadAcct = !!snap.data.wdesk_acct, acct = jp(snap.data.wdesk_acct) || { bal: 0, pos: [], ord: [], hist: [], bots: [] };
  const map = jp(snap.data.wdesk_srvmap) || {}, pref = String(jp(snap.data.wdesk_xsrc) || snap.data.wdesk_xsrc || 'bybit').includes('binance') ? 'binance' : 'bybit';
  const symOfK = k => k && k.startsWith('binance:') ? k.slice(8) : null;
  const actBot = b => !b.replay && b.ex !== 'bybit' && b.state !== 'stopped' && b.state !== 'done' && ['elliott', 'grid', 'channel'].includes(b.type);
  const syms = [...new Set([...(acct.bots || []).filter(actBot).map(b => symOfK(b.key)), ...(acct.pos || []).filter(p => !p.replay && p.bot != null).map(p => symOfK(p.key))].filter(y => y && map[y]))].slice(0, 12);
  const LAs = jp(snap.data.wdesk_la) || [], laAct = LAs.filter(e => (e.src === 'binance' || e.src === 'bybit') && map[e.sym]).slice(0, 20); // Bybit-Charts: Kerzen von Bybit Perpetual wie in der App
  if (!syms.length && !laAct.length) return { skip: 'nobots', w: eng.w || null };
  const data = { ...snap.data };
  // Fortschritt der Live-Analysen (welche Kerze schon gezählt ist) liegt im kleinen eng-Eintrag
  if (eng.v === head.v && eng.la) LAs.forEach(e => { const g = eng.la[e.id]; if (g) Object.assign(e, g); });
  const laCur = () => JSON.stringify(LAs.map(e => [e.id, e.cur, e.skc, e.ann, e.pend, e.skA])), laCurBefore = laCur();
  // Fortschritt gilt nur für denselben Stand; hat die App inzwischen gespeichert, ab ihrem Zeitpunkt weiterrechnen
  const same = eng.v === head.v, prog = same ? (eng.t || {}) : {}, seen = same ? (eng.b || {}) : {};
  const before = JSON.stringify(acct, (k, v) => k === 'lpx' ? undefined : v);
  const events = [];
  const bxIds = new Set((acct.bots || []).filter(b => b.ex === 'bybit').map(b => b.id));
  let calp = null; { const g = acct.gcal; if (g && (+g.b > 0 || +g.a > 0)) { try { calp = calPauseAt(await calEv(), now, g.b, g.a); } catch (_) {} } }
  const E = makeEngine({ acct, data, calp, hold: o => o.ex === 'bybit' || (o.bot != null && bxIds.has(o.bot)), notify: (kind, title, body, nav, sym) => events.push({ kind, title, body: body || '', nav: Object.assign({ sym, tf: null, tab: kind === 'bot' ? 'bots' : 'chart' }, nav || {}) }) });
  const out = [], nprog = { ...prog }, nseen = JSON.parse(JSON.stringify(seen));
  const nowC = Math.floor(now / 60e3) * 60e3; // Beginn der laufenden Minute
  for (const y of syms) {
    const code = map[y], info = { sym: y, bots: acct.bots.filter(b => actBot(b) && symOfK(b.key) === y).length, pos: acct.pos.filter(p => !p.replay && p.bot != null && symOfK(p.key) === y).length };
    try {
      let from = prog[y] != null ? prog[y] : (head.dev === 'server' ? nowC - 2 * 60e3 : Math.floor(head.t / 60e3) * 60e3);
      from = Math.max(from, nowC - 999 * 60e3);
      const need = Math.max(2, Math.ceil((nowC - from) / 60e3) + 1);
      const m1 = await klines(code, '1m', Math.min(1000, need + 1), pref); if (m1.err) { info.err = m1.err; out.push(info); continue; }
      const nb = m1.bars.filter(b => b.t > from && b.t + 60e3 <= now); info.src = m1.src;
      const last = m1.bars.filter(b => b.t + 60e3 <= now).pop(); info.px = last ? last.c : m1.bars[m1.bars.length - 1].c;
      const ebots = acct.bots.filter(b => actBot(b) && b.type === 'elliott' && symOfK(b.key) === y);
      const tfs = new Set(); ebots.forEach(b => (b.tfs || [b.tf]).forEach(t => { if (t && t !== 'csv') { tfs.add(t); if (b.fine && LTF[t]) tfs.add(LTF[t]); } }));
      // 15m-Kerzen: Kontext der App im Hintergrund (Zeiteinheit 15m)
      let b15 = null;
      if (tfs.has('15m') && nb.some(b => (b.t + 60e3) % 9e5 === 0)) { const r = await klines(code, '15m', 1000, pref); if (!r.err) b15 = r.bars; }
      E.S.sym = y; E.S.tfData = {};
      for (const b of nb) {
        const k = Math.floor(b.t / 9e5) * 9e5; let bars;
        if (b15) { const i = b15.findIndex(x => x.t === k); bars = i >= 0 ? b15.slice(0, i + 1) : [...b15]; const lb = bars[bars.length - 1]; bars[bars.length - 1] = { ...lb, c: b.c }; }
        else bars = [{ t: k, o: b.o, h: b.h, l: b.l, c: b.c, v: b.v }];
        E.S.bars = bars;
        E.onPrice(b.h, b.l, b.c, (b.t + 60e3) % 9e5 === 0);
      }
      if (last) { const lb = E.S.bars[E.S.bars.length - 1]; if (!b15 || !nb.length) E.S.bars = [{ t: Math.floor(last.t / 9e5) * 9e5, o: last.o, h: last.h, l: last.l, c: last.c, v: last.v }]; else if (lb) lb.c = last.c; }
      // höhere Zeiteinheiten: nur neu laden, wenn dort eine Kerze fertig geworden ist
      const sn = nseen[y] || (nseen[y] = {});
      for (const tf of tfs) {
        if (tf === '15m') continue; const ms = E.TFMS[tf]; if (!ms) continue; const per = Math.floor(now / ms) * ms;
        if (sn[tf] === per) continue;
        const r = await klines(code, tf, 1000, pref); if (r.err) continue;
        E.S.tfData[tf] = { bars: r.bars, ts: now, sym: y };
        if (r.bars[r.bars.length - 1].t >= per) sn[tf] = per; // fertige Kerze ist da
      }
      { const uT = new Set(); ebots.filter(b => b.ud).forEach(b => (b.tfs || []).forEach(t => uT.add(t))); if (uT.size) E.S.ud = await udFor(env, uT, now, pref); }
      if (Object.keys(E.S.tfData).length) E.eBotTick(false);
      if (nb.length) nprog[y] = nb[nb.length - 1].t;
    } catch (e) { info.err = String(e && e.message || e); }
    out.push(info);
  }
  // ---- Live-Analysen ----
  // Wie in der App: nach jedem Kerzenschluss neu zählen, und jede Minute prüfen,
  // ob eine Marke gebrochen oder ein Ziel erreicht wurde (dafür reichen die letzten Kerzen).
  const laOut = []; let budget = 4;
  const order = laAct.map((e, i) => ({ e, i }));
  for (const { e, i } of order) {
    const info = { sym: e.sym, tf: e.tf };
    try {
      const ms = E.TFMS[e.tf]; if (!ms) continue;
      const since = e.chkT || 0, n = Math.min(1000, Math.max(3, Math.ceil((now - since) / ms) + 2));
      const lp = e.src === 'bybit' ? 'bybit' : pref, tl = await klines(map[e.sym], e.tf, n, lp); if (tl.err) { info.err = tl.err; laOut.push(info); continue; }
      const T = tl.bars; let hi = -Infinity, lo = Infinity;
      for (const b of T) { if (b.t < since) continue; if (b.t === e.chkT && e.bH != null) { if (b.h > e.bH) hi = Math.max(hi, b.h); if (b.l < e.bL) lo = Math.min(lo, b.l); } else { hi = Math.max(hi, b.h); lo = Math.min(lo, b.l); } }
      const trig = ['cur', 'skc'].some(f => { const c = e[f]; return c && !c.none && ((!c.dead && c.inv != null && (c.invUp ? hi > c.inv : lo < c.inv)) || (!c.hit && !c.dead && c.tgt != null && (c.tgtUp ? hi >= c.tgt : lo <= c.tgt))); });
      const closedT = T.length >= 2 ? T[T.length - 2].t : null;
      const due = closedT != null && e.lastT !== closedT;
      if ((trig || due) && budget > 0) {
        const full = await klines(map[e.sym], e.tf, 1000, lp);
        if (!full.err && full.bars.length > 60) {
          budget--; const msgs = [];
          E.laProc(e, full.bars, msgs);
          msgs.forEach(m => events.push({ kind: 'live', title: m.title, body: m.body || '', nav: { sym: e.sym, tf: e.tf, tab: 'chart' } }));
          info.ran = true;
        }
      }
      const c = e.cur || {}; info.st = c.none ? 'keine Zählung' : (c.st ? `${c.dead ? 'ungültig: ' : ''}${c.st} · ${c.q} %` : 'wartet'); info.src = tl.src;
    } catch (er) { info.err = String(er && er.message || er); }
    laOut.push(info);
  }
  if (laOut.some(x => x.ran)) data.wdesk_la = JSON.stringify(LAs);
  const after = JSON.stringify(acct, (k, v) => k === 'lpx' ? undefined : v);
  const changed = after !== before, important = events.length > 0 || laCur() !== laCurBefore;
  const laRan = laOut.some(x => x.ran), laProg = {};
  LAs.forEach(e => { if (e.lastT != null) laProg[e.id] = { lastT: e.lastT, chkT: e.chkT, bH: e.bH, bL: e.bL }; });
  const ms = Date.now() - t0run;
  const res = { syms: out, la: laOut, events: events.map(e => e.title + ' · ' + e.body), changed, ms, w: eng.w || null, last: eng.r || null };
  if (opt.dry) return res;
  if ((changed || important) && (important || !eng.w || now - eng.w >= ENG_WRITE)) {
    // neuen Stand speichern → die App lädt ihn beim nächsten Öffnen
    if (hadAcct || changed) data.wdesk_acct = after;
    if (events.length) {
      const inb = jp(data.wdesk_inbox) || [];
      events.forEach((e, i) => inb.unshift({ id: (now + i).toString(36) + 'srv', t: now, kind: e.kind, title: e.title, body: e.body + ' · ☁️ Server', nav: e.nav, read: false }));
      if (inb.length > 150) inb.length = 150; data.wdesk_inbox = JSON.stringify(inb);
    }
    // hat die App inzwischen einen neueren Stand geschickt? Dann nicht überschreiben – nächste Minute mit dem neuen Stand neu rechnen
    { const h2 = await KV.get('head', 'json'); if (h2 && h2.v !== head.v) { res.conflict = true; return res; } }
    const v = head.v + 1;
    await KV.put('snap', JSON.stringify({ v, data }));
    await KV.put('head', JSON.stringify({ v, t: now, dev: 'server', name: 'Server ☁️', lead: head.lead }));
    const r = events.length ? events[events.length - 1].title : 'Zwischenstand';
    await KV.put('eng', JSON.stringify({ v, t: nprog, b: nseen, w: now, r, la: laProg }));
    res.saved = v;
    for (const e of events.slice(0, 6)) await pushAll(env, { kind: e.kind || 'bot', title: e.title, body: e.body, tag: (e.kind === 'live' ? 'la-' : 'bot-') + now + '-' + Math.random().toString(36).slice(2, 6), nav: { sym: e.nav.sym, tf: e.nav.tf || null, tab: e.nav.tab } }, false);
    { const lv = events.find(e => e.kind === 'live' && e.nav && map[e.nav.sym]); if (lv) { try { await aiAuto(env, { sym: lv.nav.sym, code: map[lv.nav.sym], tf: lv.nav.tf, title: lv.title, body: lv.body }); } catch (_) {} } }
  } else {
    const per = !changed && (!eng.w || now - eng.w >= ENG_WRITE || eng.v !== head.v);
    if (per || laRan) {
      // offene Bot-Änderungen (noch nicht gespeichert) → deren Fortschritt NICHT vorrücken, damit nichts verloren geht
      const base = eng.v === head.v ? { ...eng } : { v: head.v, t: {}, b: {}, w: null, r: null };
      if (!changed) { base.t = nprog; base.b = nseen; }
      if (per) base.w = now;
      base.la = laProg; base.v = head.v;
      await KV.put('eng', JSON.stringify(base));
    }
  }
  return res;
}

// ================= 🟠 Bots handeln über Bybit Demo =================
// Bybit ist maßgeblich: Stop und Ziele liegen als Orders an der Börse. Der Server eröffnet nach den Signalen
// der Elliott-Bots (gleicher Code wie in der App), zieht den Stop nach (Einstand, Nachzieh-Stop) und bucht
// Ergebnisse so, wie Bybit sie abrechnet. Nur das Demo-Konto – echtes Geld kommt erst in einem eigenen Schritt.
const BX_LEV_MAX = 20, BX_POS_MAX = 15, BX_FEE = 0.00055;
const bxNum = (v, d) => { const x = parseFloat(v); return isFinite(x) ? x : d; };
const bxDec = s => Math.max(0, (String(s).split('.')[1] || '').replace(/0+$/, '').length);
const bxFloor = (x, s) => +(Math.floor(x / s + 1e-9) * s).toFixed(bxDec(s) + 2);
const bxRnd = (x, s, dir) => +((dir > 0 ? Math.ceil(x / s - 1e-9) : dir < 0 ? Math.floor(x / s + 1e-9) : Math.round(x / s)) * s).toFixed(bxDec(s) + 2);
const bxS = (x, s) => x.toFixed(bxDec(s));
const kbM = v => '$' + new Intl.NumberFormat('de-DE', { maximumFractionDigits: 2 }).format(v);
const bxMoney = v => (v < 0 ? '-' : '+') + '$' + new Intl.NumberFormat('de-DE', { minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(Math.abs(v));
const bxPriceErr = e => e && (e.code === 10001 || e.code === 110003 || e.code === 30208 || e.code === 30209) && /price/i.test(e.message || '');
async function bxCall(env, method, path, params) {
  const r = await bybit(env, env.__live ? 'live' : 'demo', method, path, params); const b = r.body || {};
  if (b.retCode === 34040 && /trading-stop/.test(path)) return { notModified: true }; // Stop/Ziel war schon so gesetzt
  if (r.status !== 200 || b.retCode !== 0) { const e = new Error((b.retMsg || b.msg || b.error || 'Fehler') + (b.retCode != null ? ` (${b.retCode})` : '')); e.code = b.retCode; throw e; }
  return b.result || {};
}
const BXI = {};
// 🔴 Bybit LIVE: eigenes Konto (Schlüssel BYBIT_KEY/BYBIT_SECRET), eigener Speicher (Präfix L:), feste Grenzen
const LIVE_CAP = { usd: 100, lev: 5, pos: 2, day: 3 };
const liveOn = env => String(env.LIVE_TRADING || '').trim().toLowerCase() === 'ja';
const liveLim = cfg => { const l = cfg.lim || {}, m = (k, v) => Math.max(k === 'lev' ? 1 : 0.01, Math.min(LIVE_CAP[k], isFinite(+v) && +v > 0 ? +v : LIVE_CAP[k])); return { usd: m('usd', l.usd), lev: Math.floor(m('lev', l.lev)), pos: Math.floor(m('pos', l.pos)), day: Math.min(LIVE_CAP.day, cfg.dayLim == null ? LIVE_CAP.day : Math.max(0.5, cfg.dayLim)) }; };
const lvTxt = t => String(t || '').replace(/🟠 Bybit Demo/g, '🔴 Bybit LIVE').replace(/Bybit[- ]Demo/g, 'Bybit LIVE');
function liveEnv(env) {
  if (env.__live) return env; const K = env.WDESK, P = 'L:';
  const KV = K ? { get: (k, t) => K.get(P + k, t), put: (k, v, o) => K.put(P + k, v, o), delete: k => K.delete(P + k) } : null;
  return Object.assign(Object.create(env), { __live: true, __KV0: K, WDESK: KV, BYBIT_DEMO_KEY: env.BYBIT_KEY, BYBIT_DEMO_SECRET: env.BYBIT_SECRET });
}
async function bxInstr(env, code) {
  if (BXI[code]) return BXI[code];
  const r = await bxCall(env, 'GET', '/v5/market/instruments-info', { category: 'linear', symbol: code }); const x = (r.list || [])[0];
  if (!x) throw new Error('Symbol bei Bybit unbekannt: ' + code);
  return (BXI[code] = { step: bxNum(x.lotSizeFilter.qtyStep, .001), min: bxNum(x.lotSizeFilter.minOrderQty, .001), tick: bxNum(x.priceFilter.tickSize, .1), maxLev: bxNum(x.leverageFilter && x.leverageFilter.maxLeverage, 25) });
}
// Gegen Überschneidungen: Was per Hand storniert/entfernt wurde, merkt sich der Server 15 Min.
// Ein gleichzeitig laufender Abgleich darf es beim Speichern nicht wieder zurückschreiben.
async function bxDead(KV, add) {
  const now = Date.now(); let d = (await KV.get('bxdel', 'json')) || {};
  for (const k in d) if (now - d[k] > 15 * 60e3) delete d[k];
  if (add && add.length) { add.forEach(id => { d[id] = now; }); await KV.put('bxdel', JSON.stringify(d)); }
  return d;
}
async function bxSave(KV, bx) { const d = await bxDead(KV); if (Object.keys(d).length) bx.pos = bx.pos.filter(q => !(q.id != null && d[q.id])); await KV.put('bx', JSON.stringify(bx)); }
async function bxLoad(KV) {
  const [b0, c0] = await Promise.all([KV.get('bx', 'json'), KV.get('bxcfg', 'json')]); // gleichzeitig lesen
  const bx = b0 || {}; bx.bots = bx.bots || {}; bx.pos = bx.pos || []; bx.hist = bx.hist || []; bx.err = bx.err || [];
  const c = c0 || {}; c.bots = c.bots || {}; c.map = c.map || {};
  return { bx, cfg: c };
}
const bxPaused = (bx, cfg, id) => { const s = bx.bots[id], c = cfg.bots[id]; return !!(s && s.paused && !(c && c.resumeT > s.pausedT)); };
function bxInb(env, bx, ev, now) { if (!ev.length) return; const L = env.__live; bx.inb = [...ev.map((e, i) => ({ id: (now + i).toString(36) + (L ? 'bl' : 'bx'), t: now, title: L ? lvTxt(e.title) : e.title, body: L ? lvTxt(e.body || '') : (e.body || ''), sym: e.sym || null })).reverse(), ...(bx.inb || [])].slice(0, 100); }
async function bxPush(env, title, body, sym) { if (env.__live) { title = lvTxt(title); body = lvTxt(body); } try { await pushAll(env, { kind: 'bot', title, body, tag: 'bx-' + Date.now() + '-' + Math.random().toString(36).slice(2, 6), nav: { sym, tab: 'bots' } }, false); } catch (_) {} }
function bxPause(bx, id, why, now) { const s = bx.bots[id] || (bx.bots[id] = {}); s.paused = why; s.pausedT = now; }
// Position bei Bybit schließen (Orders weg, Rest per Market reduce-only)
async function bxClose(env, p, x, why) {
  p.closing = p.closing || why;
  try { await bxCall(env, 'POST', '/v5/order/cancel-all', { category: 'linear', symbol: p.code }); } catch (_) {}
  const sz = bxNum(x && x.size, 0); if (sz <= 0) return;
  await bxCall(env, 'POST', '/v5/order/create', { category: 'linear', symbol: p.code, side: p.dir > 0 ? 'Sell' : 'Buy', orderType: 'Market', qty: String(x.size), reduceOnly: true, positionIdx: 0 });
}
// Abrechnung gehört zu dieser Position (gleicher Einstiegspreis) – nicht zur vorigen beim Signalwechsel
const bxSameEntry = (x, e) => { const a = bxNum(x.avgEntryPrice, 0); return !(a > 0) || !(e > 0) || Math.abs(a - e) / e < 0.002; };
const bxEst = (dir, e, x, q) => (dir * (x - e) - BX_FEE * (e + x)) * (q || 0);
// geschätzte Buchungen nachkorrigieren, sobald Bybit die Abrechnung liefert (24 Std. lang, je Eintrag alle 10 Min., max. 2 pro Lauf)
async function bxEstFix(env, bx, cfg, now, log) {
  let n = 0;
  for (const h of bx.hist) { // schon nachkorrigierte alte $0-Trades: R war fälschlich 0 → unbekannt
    if ((h.fixed || h.est) && !h.r$ && h.R === 0 && h.pnl) { h.R = null; if (h.bot != null) { const s = bx.bots[h.bot]; if (s && s.rs) s.rs = s.rs.filter(x => x.t1 !== h.t1); } }
  }
  for (const h of bx.hist) {
    if (n >= 2) break;
    // Altfälle: mit $0 gebucht, obwohl sich der Kurs bewegt hat → erst schätzen, dann nachfragen
    if (!h.est && !h.estChk && h.mode === 'fut' && h.pnl === 0 && h.entry > 0 && h.exit > 0 && h.exit !== h.entry && now - (h.t1 || 0) < 2 * 864e5) { h.estChk = 1; h.est = true; const v = bxEst(h.dir, h.entry, h.exit, h.qty); bxEstSet(bx, h, v, h.exit); h.why = String(h.why || '').replace(/ \(geschätzt\)$/, '') + ' (geschätzt)'; log(`${h.label}: $0-Buchung → geschätzt ${bxMoney(v)}`); }
    if (!h.est || now - (h.t1 || 0) > 864e5 || now - (h.estT || 0) < 10 * 60e3) continue;
    n++; h.estT = now;
    const code = h.code || (cfg.map && cfg.map[h.sym]) || String(h.sym || '').replace('/', ''); if (!code) continue;
    try {
      const r = await bxCall(env, 'GET', '/v5/position/closed-pnl', { category: 'linear', symbol: code, startTime: String((h.t0 || h.t1) - 60e3), limit: '50' }); const done = new Set(bx.booked || []);
      const L = (r.list || []).filter(x => +x.createdTime >= (h.t0 || h.t1) - 60e3 && +x.createdTime <= h.t1 + 30 * 60e3 && !done.has(x.orderId + ':' + x.createdTime) && [h.entry, ...(h.ents || [])].some(e => bxSameEntry(x, e))); if (!L.length) continue;
      const q = L.reduce((s, x) => s + bxNum(x.closedSize, 0), 0), v = L.reduce((s, x) => s + bxNum(x.closedPnl, 0), 0), ex = q > 0 ? L.reduce((s, x) => s + bxNum(x.avgExitPrice, 0) * bxNum(x.closedSize, 0), 0) / q : h.exit;
      const old = h.pnl; bxEstSet(bx, h, v, ex); h.est = undefined; h.why = String(h.why || '').replace(/ \(geschätzt\)$/, ''); h.fixed = true;
      bx.booked = [...L.map(x => x.orderId + ':' + x.createdTime), ...(bx.booked || [])].slice(0, 200);
      log(`${h.label}: Buchung von Bybit nachgeholt ${bxMoney(old)} → ${bxMoney(v)}`);
    } catch (_) {}
  }
}
function bxEstSet(bx, h, v, ex) {
  // R nur, wenn das Risiko bekannt ist (bei alten $0-Buchungen nicht) – sonst „unbekannt“ statt falsch 0
  const old = h.pnl || 0, R = h.r$ ? v / h.r$ : h.R != null && old ? h.R * v / old : null; h.pnl = v; h.exit = ex;
  if (h.bot != null) { const s = bx.bots[h.bot]; if (s) { s.pnl = (s.pnl || 0) + v - old; const e = (s.rs || []).find(x => x.t1 === h.t1); if (e) { if (R != null && isFinite(R)) e.R = R; else s.rs = s.rs.filter(x => x !== e); } } }
  h.R = R != null && isFinite(R) ? R : null;
}
// Positionen, die nicht aus der App/vom Server kamen (z. B. direkt bei Bybit), nach dem Schließen trotzdem im Verlauf buchen
async function bxExtBook(env, bx, now, since, code, why) {
  const q = { category: 'linear', startTime: String(Math.max(since, now - 7 * 864e5)), limit: '100' }; if (code) q.symbol = code;
  const r = await bxCall(env, 'GET', '/v5/position/closed-pnl', q), done = new Set(bx.booked || []), busy = new Set(bx.pos.filter(p => p.mode !== 'spot').map(p => p.code)); let n = 0;
  for (const x of (r.list || [])) {
    const k = x.orderId + ':' + x.createdTime; if (done.has(k) || busy.has(x.symbol)) continue;
    const dir = x.side === 'Buy' ? -1 : 1, qty = bxNum(x.closedSize, 0) || bxNum(x.qty, 0), t1 = +x.updatedTime || +x.createdTime;
    if (bx.hist.some(h => h.code === x.symbol && !h.ext && Math.abs((h.t1 || 0) - t1) < 30 * 60e3)) continue; // gehört zu einer schon gebuchten App-/Bot-Position
    bx.hist.push({ code: x.symbol, id: 'x' + x.orderId, bot: null, hand: true, ext: true, mode: 'fut', label: x.symbol.replace(/USDT$/, '/USDT') + ' 🔗', sym: x.symbol.replace(/USDT$/, '/USDT'), dir, entry: bxNum(x.avgEntryPrice, 0), exit: bxNum(x.avgExitPrice, 0), qty, pnl: bxNum(x.closedPnl, 0), R: null, why: why || 'außerhalb der App', tf: null, wave: null, strat: null, t0: +x.createdTime, t1, ex: 'bybit', lev: bxNum(x.leverage, 0) || null });
    bx.booked = [k, ...(bx.booked || [])].slice(0, 200); done.add(k); n++;
  }
  if (n) { bx.hist.sort((a, b) => (b.t1 || 0) - (a.t1 || 0)); if (bx.hist.length > 100) bx.hist.length = 100; }
  return n;
}
// geschlossene Position so buchen, wie Bybit abgerechnet hat
async function bxBook(env, bx, p, now, ev) {
  let L = [];
  try { const r = await bxCall(env, 'GET', '/v5/position/closed-pnl', { category: 'linear', symbol: p.code, startTime: String(p.t0 - 60e3), limit: '50' }); const done = new Set(bx.booked || []); L = (r.list || []).filter(x => +x.createdTime >= p.t0 - 60e3 && !done.has(x.orderId + ':' + x.createdTime) && [p.entry, ...(p.ents || [])].some(e => bxSameEntry(x, e))); } catch (_) {}
  p.bookTry = (p.bookTry || 0) + 1;
  if (!L.length && p.bookTry < 30) return false; // Abrechnung noch nicht da → bis zu 30 Min. weiter fragen
  const q = L.reduce((s, x) => s + bxNum(x.closedSize, 0), 0), est = !L.length;
  const exit = q > 0 ? L.reduce((s, x) => s + bxNum(x.avgExitPrice, 0) * bxNum(x.closedSize, 0), 0) / q : (p.lastPx || p.entry);
  // keine Abrechnung von Bybit: Gewinn aus Kursen schätzen (statt $0), später nachkorrigieren
  const pnl = est ? bxEst(p.dir, p.entry, exit, p.qty0b) : L.reduce((s, x) => s + bxNum(x.closedPnl, 0), 0);
  // Grund aus den Ausführungen: Ausstieg auf einem Ziel-Preis = Ziel, sonst Stop
  const tpP = p.tps.filter(t => !t.skip && !t.small).map(t => t.pb || t.p), onTP = x => tpP.some(tp => Math.abs(bxNum(x.avgExitPrice, 0) - tp) <= Math.max(p.tick || 0, tp * 4e-4));
  const nT = L.filter(onTP).length, rest = L.length - nT, beSL = p.sl != null && p.dir * (p.sl - p.entry) >= -1.5 * (p.tick || 0);
  const stopWhy = p.slMoved ? 'Nachzieh-Stop' : beSL ? 'Einstand' : 'Stop';
  const why = (p.closing || (L.length && !rest ? (nT >= tpP.length && tpP.length > 1 ? 'Ziele erreicht' : 'Ziel erreicht') : nT || (p.hits || 0) ? 'Ziel 1 + ' + stopWhy : stopWhy)) + (est ? ' (geschätzt)' : '');
  const h = { est: est || undefined, code: p.code, r$: p.risk$ || null, id: p.id, bot: p.kind === 'hand' ? null : p.bot, hand: p.kind === 'hand', mode: 'fut', label: p.label, sym: p.sym, dir: p.dir, entry: p.entry, exit, qty: p.qtyAll || p.qty0b, adds: p.adds || undefined, ents: p.ents || undefined, pnl, R: p.risk$ ? pnl / p.risk$ : null, why, tf: p.btf || null, wave: p.wave || null, strat: p.strat || null, cpA: p.cpA || undefined, flt: p.flt || undefined, t0: p.t0, t1: now, ex: 'bybit', lev: p.levB };
  bx.hist.unshift(h); if (bx.hist.length > 100) bx.hist.length = 100;
  bx.booked = [...L.map(x => x.orderId + ':' + x.createdTime), ...(bx.booked || [])].slice(0, 200); // nie doppelt buchen
  if (p.kind !== 'hand') { const s = bx.bots[p.bot] || (bx.bots[p.bot] = {}); s.trades = (s.trades || 0) + 1; s.pnl = (s.pnl || 0) + pnl; if (h.R != null && isFinite(h.R)) s.rs = [...(s.rs || []), { R: h.R, t1: now, tf: p.btf || null, wave: p.wave || null }].slice(-300); }
  bx.pos = bx.pos.filter(x => x !== p);
  ev.push({ title: `🟠 Bybit Demo: ${p.label} ${p.dir > 0 ? 'Long' : 'Short'} geschlossen`, body: `${why} · ${bxMoney(pnl)} · Ausstieg ${deNum(exit)}`, sym: p.sym });
  return true;
}
// neue Position aus dem Bot-Signal bei Bybit eröffnen
async function bxOpen(env, p, code, now) {
  const ins = await bxInstr(env, code);
  const qty = bxFloor(p.qty, ins.step); if (!(qty >= ins.min)) throw new Error(`Menge ${qty} unter Bybit-Minimum ${ins.min} – Risiko erhöhen`);
  const lev = Math.max(1, Math.min(Math.floor(p.lev), BX_LEV_MAX, Math.floor(ins.maxLev)));
  try { await bxCall(env, 'POST', '/v5/position/set-leverage', { category: 'linear', symbol: code, buyLeverage: String(lev), sellLeverage: String(lev) }); } catch (e) { if (e.code !== 110043) throw e; }
  const sl = bxRnd(p.sl, ins.tick, -p.dir);
  const r = await bxCall(env, 'POST', '/v5/order/create', { category: 'linear', symbol: code, side: p.dir > 0 ? 'Buy' : 'Sell', orderType: 'Market', qty: bxS(qty, ins.step), stopLoss: bxS(sl, ins.tick), slTriggerBy: 'LastPrice', tpslMode: 'Full', positionIdx: 0, orderLinkId: 'wd' + p.id });
  Object.assign(p, { ex: 'bybit', code, qty0b: qty, step: ins.step, tick: ins.tick, min: ins.min, levB: lev, oid: r.orderId, filled: false, t0: now, sl, hits: 0 });
  try { const pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', symbol: code }); const x = (pl.list || []).find(y => bxNum(y.size, 0) > 0); if (x) { p.entry = bxNum(x.avgPrice, p.entry); p.filled = true; } } catch (_) {}
  // Ziele als Limit-Orders, die die Position nur verkleinern
  let left = qty; const errs = [];
  for (let k = 0; k < p.tps.length; k++) {
    const t = p.tps[k], last = k === p.tps.length - 1, q = last ? +left.toFixed(bxDec(ins.step) + 2) : bxFloor(qty * t.pct / 100, ins.step);
    if (!(q >= ins.min)) { t.skip = true; continue; }
    left -= q; t.q = q; t.pb = bxRnd(t.p, ins.tick, 0);
    try { await bxCall(env, 'POST', '/v5/order/create', { category: 'linear', symbol: code, side: p.dir > 0 ? 'Sell' : 'Buy', orderType: 'Limit', qty: bxS(q, ins.step), price: bxS(t.pb, ins.tick), reduceOnly: true, timeInForce: 'GTC', positionIdx: 0, orderLinkId: 'wd' + p.id + 't' + k }); }
    catch (e) { if (bxPriceErr(e)) { t.miss = now; errs.push(`Ziel ${k + 1}: zu weit vom Kurs (${e.message}) – wird nachgeholt, sobald der Kurs näher ist`); } else errs.push(`Ziel ${k + 1}: ${e.message}`); }
  }
  return errs;
}
// Stop nachziehen: Einstand nach Ziel 1, Nachzieh-Stop im Abstand der Wellen-Größe (wie in der App)
async function bxManage(env, p, x, now, pref) {
  const sz = bxNum(x.size, 0), d = p.dir, done = 1 - sz / p.qty0b;
  let cum = 0, hits = 0; for (const t of p.tps) { if (t.skip || !(t.q > 0)) continue; cum += t.q; if (p.qty0b - sz - (p.partQ || 0) >= cum - p.step / 2) hits++; }
  if (hits > (p.hits || 0)) p.hits = hits;
  // abgelehnte Ziele (Preis lag außerhalb der Bybit-Spanne) alle 10 Min. erneut legen
  const ms = p.tps.filter(t => t.miss && !t.hit && !t.skip && t.q > 0 && now - t.miss >= 10 * 60e3);
  if (ms.length && sz > 0 && p.mode !== 'spot') { const k0 = p.tps.indexOf(ms[0]), t = ms[0], q = Math.min(t.q, sz);
    try { await bxCall(env, 'POST', '/v5/order/create', { category: 'linear', symbol: p.code, side: d > 0 ? 'Sell' : 'Buy', orderType: 'Limit', qty: bxS(q, p.step), price: bxS(t.pb || bxRnd(t.p, p.tick, 0), p.tick), reduceOnly: true, timeInForce: 'GTC', positionIdx: 0, orderLinkId: 'wd' + p.id + 't' + k0 + 'r' + Math.floor(now / 6e4) }); t.miss = 0; t.late = now; }
    catch (e) { if (bxPriceErr(e)) t.miss = now; else { t.miss = 0; t.skip = true; } } }
  if (p.manual) return null; // von Hand übernommen: Stop/Ziele nicht mehr automatisch verschieben
  const cur = bxNum(x.stopLoss, 0); let want = cur > 0 ? cur : p.sl, why = null;
  if (p.hits >= 1 && p.be && d * (p.entry - want) > 0) { want = p.entry; why = 'be'; }
  if (p.wr && p.sl > 0 && (cur <= 0 || d * (p.sl - want) > 0)) { want = p.sl; why = 'wr'; } // 🌊 Wellen-Reiter: Stop vom Bot an Wellenpunkte gezogen
  let last = null;
  if (p.trail > 0) {
    const age = now - p.t0, tf = age < 950 * 60e3 ? '1m' : '15m', ms = tf === '1m' ? 60e3 : 9e5;
    const k = await klines(p.code, tf, Math.min(1000, Math.ceil(age / ms) + 2), pref);
    if (!k.err) {
      const B = k.bars.filter(b => b.t >= Math.floor(p.t0 / ms) * ms + (tf === '1m' ? 60e3 : 0)); let ext = p.entry;
      B.forEach(b => { ext = d > 0 ? Math.max(ext, b.h) : Math.min(ext, b.l); }); last = k.bars[k.bars.length - 1].c; p.lastPx = last;
      const r0 = p.sl0 != null ? Math.abs(p.entry - p.sl0) : 0, on = !p.tst || p.tst === 'now' || !(r0 > 0) || (p.tst === 'tp1' ? (p.hits || 0) >= 1 : d * (ext - p.entry) >= r0); // Nachzieh-Stop ab: sofort | +1 R | nach Ziel 1
      if (on) { const ns = ext * (1 - d * p.trail / 100); if (d * (ns - want) > 0) { want = ns; why = 'trail'; } }
    }
  }
  want = bxRnd(want, p.tick, -d);
  if (why && (cur <= 0 || d * (want - cur) >= p.tick * .999)) {
    if (last != null && d * (last - want) <= 0) { await bxClose(env, p, x, why === 'be' ? 'Einstand' : why === 'wr' ? 'Wellen-Stop' : 'Nachzieh-Stop'); return 'closed'; }
    try { await bxCall(env, 'POST', '/v5/position/trading-stop', { category: 'linear', symbol: p.code, stopLoss: bxS(want, p.tick), slTriggerBy: p.trig || 'LastPrice', tpslMode: 'Full', positionIdx: 0 }); }
    catch (e) { // Kurs schon (fast) am neuen Stop → wie in der App sofort schließen, sonst nächste Minute erneut
      if (last != null && d * (last - want) <= Math.abs(want) * .002) { await bxClose(env, p, x, why === 'be' ? 'Einstand' : why === 'wr' ? 'Wellen-Stop' : 'Nachzieh-Stop'); return 'closed'; } throw e; }
    p.sl = want; if (why === 'trail') p.slMoved = true; return why;
  }
  return null;
}
// ---- ✋ Hand-Orders aus der App an Bybit Demo (Futures + Spot) ----
// Futures: Stop liegt als Positions-Stop bei Bybit, Ziele als Limit-Orders (nur verkleinernd).
// Spot: Ziele als Limit-Verkäufe bei Bybit; den Stop überwacht der Server jede Minute (Spot kennt keinen Positions-Stop).
const BXIS = {};
async function bxInstrSpot(env, code) {
  if (BXIS[code]) return BXIS[code];
  const r = await bxCall(env, 'GET', '/v5/market/instruments-info', { category: 'spot', symbol: code }); const x = (r.list || [])[0];
  if (!x) throw new Error('Diesen Spot-Markt gibt es bei Bybit nicht: ' + code);
  const lf = x.lotSizeFilter || {};
  return (BXIS[code] = { step: bxNum(lf.basePrecision, .000001), min: bxNum(lf.minOrderQty, 0), minAmt: bxNum(lf.minOrderAmt, 1), tick: bxNum(x.priceFilter && x.priceFilter.tickSize, .01), base: x.baseCoin || code.replace(/USDT$/, '') });
}
// Ziele (nur noch offene) neu legen; Futures reduce-only, Spot normale Limit-Verkäufe
async function bxPlaceTPs(env, p, size) {
  const open = p.tps.filter(t => !t.hit && !t.skip), sum = open.reduce((s, t) => s + t.pct, 0) || 1; let left = size; const errs = [];
  p.tpv = (p.tpv || 0) + 1;
  for (let k = 0; k < open.length; k++) {
    const t = open[k], last = k === open.length - 1, q = last ? +left.toFixed(bxDec(p.step) + 2) : bxFloor(size * t.pct / sum, p.step);
    t.pb = bxRnd(t.p, p.tick, 0);
    if (!(q > 0) || q < (p.min || 0) || (p.mode === 'spot' && q * t.pb < (p.minAmt || 0))) { t.small = true; t.q = 0; continue; }
    t.q = q; t.small = false;
    left -= q;
    const body = { category: p.mode === 'spot' ? 'spot' : 'linear', symbol: p.code, side: p.dir > 0 ? 'Sell' : 'Buy', orderType: 'Limit', qty: bxS(q, p.step), price: bxS(t.pb, p.tick), timeInForce: 'GTC', orderLinkId: 'wh' + p.id + 'v' + p.tpv + 't' + p.tps.indexOf(t) };
    if (p.mode !== 'spot') { body.reduceOnly = true; body.positionIdx = 0; }
    try { const r = await bxCall(env, 'POST', '/v5/order/create', body); t.oid = r.orderId; t.miss = 0; } catch (e) { if (bxPriceErr(e)) { t.miss = Date.now(); errs.push(`Ziel ${p.tps.indexOf(t) + 1}: zu weit vom Kurs – wird nachgeholt`); } else errs.push(`Ziel ${p.tps.indexOf(t) + 1}: ${e.message}`); }
  }
  return errs;
}
async function bxCancelTPs(env, p) {
  for (const t of p.tps) if (t.oid && !t.hit) { try { await bxCall(env, 'POST', '/v5/order/cancel', { category: p.mode === 'spot' ? 'spot' : 'linear', symbol: p.code, orderId: t.oid }); } catch (_) {} t.oid = null; }
}
// ＋ Aufstocken fertigstellen: Ausführung bei Bybit nachsehen, dann Einstieg, Risiko, Stop und Ziele an die neue Größe anpassen.
// p.addP steht schon VOR der Order im Speicher – bricht der Lauf mittendrin ab, holt der nächste Bot-Lauf das hier nach.
async function bxAddDone(env, p, now, tries) {
  const a = p.addP, d = p.dir, warn = [], fin = /^(Filled|Cancelled|PartiallyFilledCanceled|Rejected|Deactivated)$/;
  const read = async () => { const r = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', symbol: p.code }); return (r.list || []).find(y => bxNum(y.size, 0) > 0 && (y.side === 'Buy' ? 1 : -1) === d); };
  let o = null;
  for (let i = 0; i < tries; i++) { if (i) await new Promise(r => setTimeout(r, 500)); o = await bxOrderStatus(env, 'linear', p.code, a.link); if (o && fin.test(o.orderStatus || '')) break; }
  const sure = o && fin.test(o.orderStatus || ''); if (!sure && now - a.t < 3 * 60e3) return { wait: true };
  let x = await read();
  // Status nicht lesbar: nach 3 Min. entscheidet die Größe der Position
  const got = o && o.cumExecQty != null && o.cumExecQty !== '' ? bxNum(o.cumExecQty, 0) : x ? Math.max(0, +(bxNum(x.size, 0) - a.q0).toFixed(8)) : 0;
  delete p.addP;
  if (!(got > 0)) return { none: true };
  const px = (o && bxNum(o.avgPrice, 0)) || a.ref, e0 = p.entry;
  p.ents = [...(p.ents || []), e0].slice(-10); p.adds = (p.adds || 0) + 1; p.qtyAll = +((p.qtyAll || p.qty0b) + got).toFixed(8);
  p.entry = x ? bxNum(x.avgPrice, e0) : (e0 * a.q0 + px * got) / (a.q0 + got);
  if (p.risk$) p.risk$ += got * Math.abs(px - a.sl);
  p.qty0b = +(p.qty0b + got).toFixed(8);
  if (!x) return { got, px, gone: true, warn }; // inzwischen ganz geschlossen → wird normal gebucht
  // Stop muss weiter für die GANZE Position bei Bybit liegen
  if (bxNum(x.stopLoss, 0) > 0) p.sl = bxNum(x.stopLoss, p.sl);
  else {
    let err = ''; try { await bxCall(env, 'POST', '/v5/position/trading-stop', { category: 'linear', symbol: p.code, stopLoss: bxS(a.sl, p.tick), slTriggerBy: p.trig || 'LastPrice', tpslMode: 'Full', positionIdx: 0 }); p.sl = a.sl; } catch (e) { err = e.message; }
    let y = null; try { y = await read(); } catch (_) {}
    if (!(y && bxNum(y.stopLoss, 0) > 0)) warn.push('Stop ist bei Bybit nicht bestätigt – bitte sofort prüfen' + (err ? ' (' + err + ')' : ''));
  }
  // Ziele: gleiche Preise, Mengen neu auf die ganze Position verteilt (erreichte Ziele fallen weg)
  try {
    const ol = await bxCall(env, 'GET', '/v5/order/realtime', { category: 'linear', symbol: p.code, openOnly: '0', limit: '50' }), open = new Set((ol.list || []).map(q => q.orderId)), mark = bxNum(x.markPrice, px), rem = [], keep = [];
    for (const t of p.tps) {
      if (t.hit) continue;
      if (t.oid && open.has(t.oid)) {
        try { await bxCall(env, 'POST', '/v5/order/cancel', { category: 'linear', symbol: p.code, orderId: t.oid }); rem.push({ p: t.p, pct: t.pct }); }
        catch (e) { if (!/110001|not exist|too late/i.test(e.message)) { keep.push(t); warn.push(`Ziel ${deNum(t.p)} behält die alte Menge`); } } // 110001 = gerade ausgeführt
      } else if (!t.oid && (t.miss || t.small) && d * (t.p - mark) > 0) rem.push({ p: t.p, pct: t.pct });
    }
    p.lcs = (p.lcs || []).filter(l => open.has(l.oid));
    x = (await read()) || x; const size = bxNum(x.size, 0), busy = p.lcs.concat(keep).reduce((m, l) => m + (l.q || 0), 0);
    p.entry = bxNum(x.avgPrice, p.entry); p.qty0b = size; p.partQ = 0; p.hits = 0; p.hitsSeen = 0; p.tps = rem;
    const free = bxFloor(size - busy, p.step); if (rem.length && free > 0) warn.push(...await bxPlaceTPs(env, p, free));
    p.tps = [...keep, ...rem];
  } catch (e) { warn.push('Ziele nicht angepasst – bitte prüfen (' + e.message + ')'); }
  const lq = bxNum(x.liqPrice, 0); if (lq > 0 && p.sl > 0 && d * (lq - p.sl) >= 0) warn.push(`Liquidation (${deNum(lq)}) liegt jetzt vor dem Stop – Position verkleinern oder Stop enger setzen`);
  return { got, px, size: bxNum(x.size, 0), warn };
}
// Stornieren nur als erledigt melden, wenn Bybit es bestätigt (oder die Order dort gar nicht mehr offen ist)
async function bxCancelSafe(env, cat, p) {
  try { await bxCall(env, 'POST', '/v5/order/cancel', { category: cat, symbol: p.code, orderLinkId: 'wh' + p.id }); return true; }
  catch (e) {
    const o = await bxOrderStatus(env, cat, p.code, 'wh' + p.id), st = o && o.orderStatus;
    if (!o || /Cancel|Reject|Deactivat/.test(st || '')) return true;
    if (/Filled/.test(st || '')) throw new Error('Die Order wurde gerade bei Bybit ausgeführt – sie erscheint gleich als offene Position (dann Schließen/Verkaufen)');
    throw new Error('Bybit hat das Stornieren abgelehnt: ' + (e.message || e) + ' – Order ist noch offen, bitte nochmal versuchen');
  }
}
// Ändern einer wartenden Order: schlägt es fehl, bei Bybit nachsehen, ob sie inzwischen ausgeführt oder weg ist (klare Meldung statt Bybit-Code)
async function bxAmendSafe(env, cat, p, body) {
  try { return await bxCall(env, 'POST', '/v5/order/amend', body); }
  catch (e) {
    const o = await bxOrderStatus(env, cat, p.code, 'wh' + p.id), st = (o && o.orderStatus) || '';
    if (/Filled/.test(st)) throw new Error('Die Order wurde gerade bei Bybit ausgeführt – sie erscheint gleich als offene Position (dann dort Stop/Ziele ändern)');
    if (!o || /Cancel|Reject|Deactivat/.test(st)) throw new Error('Die Order ist bei Bybit nicht mehr offen (ausgeführt, storniert oder abgelaufen) – die Liste wird gleich aktualisiert');
    throw e;
  }
}
// Nur den tatsächlich gemeldeten offenen Einstieg übernehmen, nicht das Amend-ACK.
function bxReadEntry(p, o) {
  if (!o || !p.oid || o.orderId !== p.oid || o.orderLinkId !== 'wh' + p.id || o.symbol !== p.code ||
      o.orderStatus !== (p.type === 'stop' ? 'Untriggered' : 'New')) return false;
  const px = Number(p.type === 'stop' ? o.triggerPrice : o.price);
  if (!(Number.isFinite(px) && px > 0)) return false;
  p.entry = px;
  return true;
}
async function bxOrderStatus(env, cat, code, link) {
  for (const path of ['/v5/order/realtime', '/v5/order/history']) {
    try { const r = await bxCall(env, 'GET', path, { category: cat, symbol: code, orderLinkId: link }); const o = (r.list || [])[0]; if (o) return o; } catch (_) {}
  }
  return null;
}
// Spot: was wurde seit dem Kauf gekauft/verkauft (Gebühr beim Kauf geht in Coins ab)
async function bxSpotFills(env, p) {
  const r = await bxCall(env, 'GET', '/v5/execution/list', { category: 'spot', symbol: p.code, startTime: String(p.t0 - 60e3), limit: '100' });
  let bq = 0, bv = 0, bfee = 0, sq = 0, sv = 0, sfee = 0, tq = 0;
  (r.list || []).forEach(x => { const q = bxNum(x.execQty, 0), px = bxNum(x.execPrice, 0), f = bxNum(x.execFee, 0);
    if (x.side === 'Buy' && (x.orderLinkId === 'wh' + p.id || x.orderId === p.oid)) { bq += q; bv += q * px; if ((x.feeCurrency || p.base) === p.base) bfee += f; else bv += f; }
    else if (x.side === 'Sell' && String(x.orderLinkId || '').startsWith('wh' + p.id)) { if (/v\d+t\d+$/.test(x.orderLinkId)) tq += q; sq += q; sv += q * px; sfee += (x.feeCurrency && x.feeCurrency !== 'USDT') ? f * px : f; } });
  return { bq, bv, bfee, net: Math.max(0, bq - bfee), sq, sv, sfee, tq };
}
async function bxSpotRun(env, bx, p, now, ev, log) {
  if (!p.filled) {
    const o = await bxOrderStatus(env, 'spot', p.code, 'wh' + p.id);
    bxReadEntry(p, o);
    const st = o && o.orderStatus;
    if (st === 'Filled' || st === 'PartiallyFilledCanceled') { const f = await bxSpotFills(env, p); if (!(f.net > 0)) return; p.filled = true; p.t0f = now; p.entry = f.bq ? f.bv / f.bq : p.entry; p.qtyNet = bxFloor(f.net, p.step); p.risk$ = Math.abs(p.entry - (p.sl || p.entry)) * p.qtyNet || p.risk$;
      ev.push({ title: `🟠 Bybit Demo: ${p.base} gekauft (Spot)`, body: `${deNum(p.qtyNet)} ${p.base} @ ${deNum(p.entry)}${p.sl ? ' · Stop ' + deNum(p.sl) + ' (Server)' : ''}`, sym: p.sym });
      (await bxPlaceTPs(env, p, p.qtyNet)).forEach(m => log(`${p.label}: ${m}`)); return; }
    if (st === 'Cancelled' || st === 'Rejected' || st === 'Deactivated' || (!o && now - p.t0 > 30 * 60e3)) { bx.pos = bx.pos.filter(q => q !== p); ev.push({ title: `🟠 Bybit Demo: Spot-Kauf ${p.base} storniert`, body: st || 'nicht gefunden', sym: p.sym }); }
    return;
  }
  const f = await bxSpotFills(env, p), rem = bxFloor(Math.max(0, p.qtyNet - f.sq), p.step);
  // Ziele erreicht?
  let cum = 0, hits = 0;
  for (const t of p.tps) { if (!(t.q > 0)) continue; cum += t.q; if (f.tq + (p.tqBase || 0) >= cum - p.step / 2) { t.hit = true; hits++; } }
  if (hits > (p.hits || 0)) { p.hits = hits; if (rem > 0) ev.push({ title: `🟠 Bybit Demo: ${p.base} Ziel ${hits} erreicht`, body: `Rest ${deNum(rem)} ${p.base}${p.be ? ' · Stop auf Einstand' : ''}`, sym: p.sym }); }
  const dust = rem < Math.max(p.min || 0, p.step) || rem * (p.lastPx || p.entry) < (p.minAmt || 1);
  if (dust || p.sold) { // fertig → buchen
    // Bybit listet Verkäufe manchmal erst mit Verzögerung: bis zu 5 Min. warten, sonst fehlt der Erlös in der Buchung
    if (p.sold && !dust && f.sq < (p.qtyNet || 0) - p.step) { if (!p.soldT) p.soldT = now; if (now - p.soldT < 5 * 60e3) return; const miss = (p.qtyNet || 0) - f.sq, px = p.lastPx || p.entry; f.sv += miss * px; f.sq += miss; log(`${p.label}: Verkauf nach 5 Min. nicht in Bybit-Liste – mit Kurs ${deNum(px)} gebucht`); }
    const pnl = f.sv - f.sfee - (p.entry * (f.bq || p.qtyNet)) + (f.bq ? 0 : 0), exit = f.sq ? f.sv / f.sq : (p.lastPx || p.entry);
    const why = p.closing || (p.hits >= p.tps.filter(t => !t.skip).length && p.tps.length ? 'Ziele erreicht' : p.hits ? 'Ziel 1 + Rest verkauft' : 'Verkauft');
    bx.hist.unshift({ id: p.id, hand: true, mode: 'spot', label: p.label, sym: p.sym, dir: 1, entry: p.entry, exit, qty: p.qtyNet, pnl, R: p.risk$ ? pnl / p.risk$ : null, why, t0: p.t0, t1: now, ex: 'bybit' }); if (bx.hist.length > 100) bx.hist.length = 100;
    bx.pos = bx.pos.filter(q => q !== p); await bxCancelTPs(env, p);
    ev.push({ title: `🟠 Bybit Demo: ${p.base} (Spot) abgeschlossen`, body: `${why} · ${bxMoney(pnl)} · Ø Verkauf ${deNum(exit)}`, sym: p.sym });
    return;
  }
  // Stop (Server): Einstand nach Ziel 1, Nachzieh-Stop, Kurs prüfen
  const k = await klines(p.code, '1m', Math.min(1000, Math.ceil((now - (p.t0f || p.t0)) / 60e3) + 2), 'bybit');
  if (k.err) return;
  const B = k.bars.filter(b => b.t >= Math.floor((p.t0f || p.t0) / 60e3) * 60e3 + 60e3), last = k.bars[k.bars.length - 1].c; p.lastPx = last;
  let sl = p.sl; if (p.hits >= 1 && p.be && sl != null && p.entry > sl) sl = p.entry;
  if (p.trail > 0) { let ext = p.entry; B.forEach(b => { ext = Math.max(ext, b.h); }); const ns = ext * (1 - p.trail / 100); if (sl == null || ns > sl) sl = ns; }
  if (sl != null && sl !== p.sl) p.sl = sl;
  const low = Math.min(last, ...B.filter(b => b.t + 60e3 <= now && b.t >= now - 3 * 60e3).map(b => b.l));
  if (p.sl != null && low <= p.sl) { p.closing = p.hits ? (p.be && p.sl >= p.entry ? 'Einstand' : 'Nachzieh-Stop') : 'Stop'; await bxSpotSell(env, p, rem); }
}
async function bxSpotSell(env, p, q) {
  await bxCancelTPs(env, p);
  // auch verwaiste Ziel-Orders dieser Position stornieren (z. B. wenn ihre Nummer nicht gespeichert werden konnte) – sie sperren sonst die Coins
  try { const o = await bxCall(env, 'GET', '/v5/order/realtime', { category: 'spot', symbol: p.code, limit: '50' }); let n = 0;
    for (const x of (o.list || [])) if (x.side === 'Sell' && String(x.orderLinkId || '').startsWith('wh' + p.id)) { try { await bxCall(env, 'POST', '/v5/order/cancel', { category: 'spot', symbol: p.code, orderId: x.orderId }); n++; } catch (_) {} }
    if (n) await new Promise(r => setTimeout(r, 800)); } catch (_) {}
  const f = await bxSpotFills(env, p), rem = bxFloor(Math.max(0, p.qtyNet - f.sq), p.step);
  // nie mehr verkaufen, als frei im Konto liegt (Gebühren/Rundung) → sonst „Insufficient balance“
  let free = null; try { const w = await bxCall(env, 'GET', '/v5/account/wallet-balance', { accountType: 'UNIFIED', coin: p.base }), c = (((w.list || [])[0] || {}).coin || []).find(x => x.coin === p.base); if (c) free = Math.max(0, bxNum(c.walletBalance, 0) - bxNum(c.locked, 0)); } catch (_) {}
  const qq = Math.min(bxFloor(q, p.step), rem, free != null ? bxFloor(free, p.step) : Infinity);
  if (!(qq > 0)) { p.sold = true; return; }
  p.sv = (p.sv || 0) + 1;
  await bxCall(env, 'POST', '/v5/order/create', { category: 'spot', symbol: p.code, side: 'Sell', orderType: 'Market', qty: bxS(qq, p.step), marketUnit: 'baseCoin', orderLinkId: 'wh' + p.id + 's' + p.sv });
  if (qq >= rem - p.step / 2 || (free != null && bxFloor(free, p.step) < rem && qq >= bxFloor(free, p.step) - p.step / 2)) p.sold = true; else await bxPlaceTPs(env, p, rem - qq);
}
// 📈 Kontostand jede Stunde merken (für die Equity-Kurve in der App), 1 Jahr
async function eqRun(env) {
  const KV = env.WDESK; if (!KV || !(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET)) return;
  const now = Date.now(), last = +(await KV.get('eqh_t')) || 0; if (now - last < 55 * 6e4) return;
  await KV.put('eqh_t', String(now));
  const wal = await bxCall(env, 'GET', '/v5/account/wallet-balance', { accountType: 'UNIFIED' }); const a = (wal.list || [])[0] || {}, eq = bxNum(a.totalEquity, null); if (eq == null) return;
  const L = (await KV.get('eqh', 'json')) || []; L.push([now, Math.round(eq * 100) / 100]); while (L.length > 9000) L.shift(); await KV.put('eqh', JSON.stringify(L));
}

// 📜 Verlauf direkt von Bybit (nur lesen): Orders, Ausführungen, Funding, geschlossene Positionen – in 7-Tage-Stücken
// ⏱ Langsame /bx-Antworten (> 3 s) mit Aufteilung ins Fehler-Protokoll, damit die Ursache sichtbar wird
function bxSlow(env, ctx, op, T0, TM, info) {
  const ms = Date.now() - T0; if (ms < 3000) return; const f = v => (v / 1e3).toFixed(1).replace('.', ',') + ' s';
  elogPush('server', `/bx/${op} langsam: ${f(ms)} – ` + Object.entries(TM).filter(([k, v]) => k !== '_' && v >= 100).map(([k, v]) => `${k} ${f(v)}`).join(' · ') + (info ? ` (${info})` : ''));
  const p = elogFlush(env).catch(() => null); if (ctx && ctx.waitUntil) ctx.waitUntil(p);
}
async function bxHistQ(env, b) {
  if (!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET)) throw new Error('Kein Bybit-Demo-Schlüssel auf dem Server');
  const kind = ['ord', 'exe', 'fund', 'pnl'].includes(b.kind) ? b.kind : 'ord', cat = b.cat === 'spot' ? 'spot' : 'linear';
  if (cat === 'spot' && (kind === 'fund' || kind === 'pnl')) return { ok: true, list: [] };
  const days = Math.max(1, Math.min(90, Math.round(+b.days || 7))), now = Date.now(), W = 7 * 864e5, sym = /^[A-Z0-9]{3,24}$/.test(b.sym || '') ? b.sym : null;
  const path = kind === 'ord' ? '/v5/order/history' : kind === 'pnl' ? '/v5/position/closed-pnl' : '/v5/execution/list';
  const out = []; let calls = 0; const WK = [];
  for (let end = now; end > now - days * 864e5; end -= W) WK.push(end);
  await bxPool(WK, 4, async end => { // Wochen gleichzeitig (höchstens 4), Seiten einer Woche nacheinander
    const start = Math.max(now - days * 864e5, end - W + 1); let cursor = '';
    for (let pg = 0; pg < 4 && calls < 36; pg++) {
      const q = { category: cat, startTime: String(start), endTime: String(end), limit: kind === 'ord' ? '50' : '100' }; if (sym) q.symbol = sym; if (kind === 'fund') q.execType = 'Funding'; if (cursor) q.cursor = cursor;
      const r = await bxCall(env, 'GET', path, q); calls++;
      (r.list || []).forEach(x => {
        if (kind === 'ord') out.push({ t: +x.createdTime, s: x.symbol, side: x.side, type: x.orderType, sot: x.stopOrderType || '', p: +x.price || null, ap: +x.avgPrice || null, q: +x.qty, f: +x.cumExecQty, st: x.orderStatus, ro: !!x.reduceOnly, tp: +x.triggerPrice || null });
        else if (kind === 'pnl') out.push({ t: +x.updatedTime || +x.createdTime, s: x.symbol, side: x.side, q: +x.closedSize || +x.qty, e: +x.avgEntryPrice, x: +x.avgExitPrice, pnl: +x.closedPnl, lev: +x.leverage, fee: (+x.openFee || 0) + (+x.closeFee || 0) });
        else if (kind === 'fund' || x.execType === 'Trade' || x.execType === 'Funding' || !x.execType) out.push({ t: +x.execTime, s: x.symbol, side: x.side, p: +x.execPrice, q: +x.execQty, fee: +x.execFee, fc: x.feeCurrency || '', et: x.execType || 'Trade', mk: x.isMaker === true || x.isMaker === 'true' });
      });
      cursor = r.nextPageCursor; if (!cursor || !(r.list || []).length) break;
    }
  });
  out.sort((a, c) => c.t - a.t); return { ok: true, list: out.slice(0, 500), days, part: calls >= 36 };
}

async function bxHand(env, b, opt = {}) { const x = await withLock(env, { wait: 25, tm: opt.tm, prio: true }, () => bxHand0(env, b, opt)); if (!x) throw new Error('Server gerade beschäftigt – bitte gleich noch einmal'); return x.r; }
async function bxCheckAmend(env, bx, p, b, cat, px, now) {
  if (!Number.isSafeInteger(b.id) || b.id !== p.id || b.code !== p.code || b.mode !== p.mode ||
      p.kind !== 'hand' || !p.oid || !['spot','fut'].includes(p.mode) || !['limit','stop'].includes(p.type) ||
      ![1,-1].includes(p.dir) || (cat === 'spot' && p.dir !== 1)) throw new Error('Order-Zuordnung unklar – bitte aktualisieren');
  const cfg = await env.WDESK.get('bxcfg', 'json') || {}, lim = liveLim(cfg);
  if (bxLocked(cfg, now)) throw new Error('Tagesverlust-Grenze erreicht – keine Einstiegsänderung');
  // Dieselbe Order belegt bereits einen Platz, keinen zusätzlichen.
  if (bx.pos.filter(q => q.kind === 'hand').length > lim.pos) throw new Error('Live-Grenze: zu viele Positionen/Orders');
  if (cat === 'linear' && !(Number.isFinite(p.levB) && p.levB >= 1 && p.levB <= lim.lev)) throw new Error('Live: Hebel unklar oder zu hoch');
  const qty = cat === 'spot' ? p.qtyAsk : p.qty0b;
  if (!(Number.isFinite(qty) && qty > 0)) throw new Error('Live: Menge unklar');
  if (!(Number.isFinite(p.sl) && p.sl > 0 && p.dir * (px - p.sl) > 0)) throw new Error('Live: Stop-Loss passt nicht zum neuen Einstieg');
  if (cat === 'linear') {
    const pl = await bxCall(env, 'GET', '/v5/position/list', { category: cat, symbol: p.code });
    const x = Array.isArray(pl.list) && pl.list.length === 1 && pl.list[0];
    if (!x || x.symbol !== p.code || typeof x.size !== 'string' || !x.size.trim() || +x.size !== 0 ||
        typeof x.leverage !== 'string' || !(+x.leverage >= 1 && +x.leverage <= lim.lev))
      throw new Error('Bybit: Position offen oder Hebel unklar/zu hoch');
  }
  const query = { category: cat, symbol: p.code, orderId: p.oid };
  if (cat === 'spot' && p.type === 'stop') query.orderFilter = 'StopOrder';
  const orders = await bxCall(env, 'GET', '/v5/order/realtime', query);
  const o = Array.isArray(orders.list) && orders.list.length === 1 && orders.list[0];
  if (!o || o.orderId !== p.oid || o.orderLinkId !== 'wh' + p.id || o.symbol !== p.code ||
      o.side !== (p.dir > 0 ? 'Buy' : 'Sell') || typeof o.qty !== 'string' || +o.qty !== qty ||
      typeof o.cumExecQty !== 'string' || !o.cumExecQty.trim() || +o.cumExecQty !== 0 ||
      o.orderStatus !== (p.type === 'stop' ? 'Untriggered' : 'New') || o.orderType !== (p.type === 'stop' ? 'Market' : 'Limit') ||
      (cat === 'linear' && +o.stopLoss !== p.sl)) throw new Error('Bybit: Order nicht mehr eindeutig offen oder Schutz abweichend');
  const ticker = await bxCall(env, 'GET', '/v5/market/tickers', { category: cat, symbol: p.code });
  const matches = Array.isArray(ticker.list) ? ticker.list.filter(x => x?.symbol === p.code) : [];
  const quote = matches.length === 1 ? matches[0] : null, mkt = Number(quote?.lastPrice);
  if (!(Number.isFinite(mkt) && mkt > 0 && typeof quote.lastPrice === 'string')) throw new Error('Live: aktueller Kurs fehlt');
  let executable = mkt;
  if (p.type === 'limit') {
    // Momentaufnahme: Bis zur Änderung bei Bybit kann sich das Orderbuch bewegen.
    const bid = Number(quote.bid1Price), ask = Number(quote.ask1Price);
    if (typeof quote.bid1Price !== 'string' || typeof quote.ask1Price !== 'string' ||
        !Number.isFinite(bid) || !Number.isFinite(ask) || bid <= 0 || bid >= ask) throw new Error('Live: Bid/Ask unklar');
    executable = p.dir > 0 ? ask : bid;
    if (p.dir * (px - executable) >= 0) throw new Error('Live: Limit auf der falschen Marktseite (Bid/Ask)');
  }
  if (qty * Math.max(px, mkt, executable) > lim.usd) throw new Error('Live: Positionswert über der Grenze');
  if ((p.type === 'limit' ? 1 : -1) * p.dir * (px - mkt) >= 0) throw new Error('Live: neuer Einstieg auf der falschen Marktseite');
}
async function bxHand0(env, b, opt = {}) {
  const KV = env.WDESK; if (!KV) throw new Error('Speicher (KV) fehlt');
  if (!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET)) throw new Error('Kein Bybit-Demo-Schlüssel auf dem Server');
  const { bx } = await bxLoad(KV), now = opt.now || Date.now(), ev = [], res = { ok: true };
  const find = () => bx.pos.find(q => q.id === +b.id || (b.code && q.code === b.code && (q.mode || 'fut') === (b.mode || 'fut')));
  const op = b.op;
  if (env.__live && op === 'open') { // Sperren + Grenzen für echtes Geld
    if (!liveOn(env)) throw new Error('Live-Handel ist auf dem Server gesperrt – in Cloudflare das Secret LIVE_TRADING = ja eintragen');
    const code0 = String(b.code || ''), cat0 = b.mode === 'spot' ? 'spot' : 'linear';
    let mkt = 0; try { const tk = await bxCall(env, 'GET', '/v5/market/tickers', { category: cat0, symbol: code0 }); mkt = bxNum(((tk.list || [])[0] || {}).lastPrice, 0); } catch (e) { mkt = 0; }
    if (!(mkt > 0)) throw new Error('Live: aktueller Kurs von Bybit nicht abrufbar – Order nicht gesendet');
    // Wert immer mit dem echten Bybit-Kurs prüfen (nie mit einem Preis vom Handy); bei Limit/Stop zählt der höhere der beiden
    const L = liveLim((await KV.get('bxcfg', 'json')) || {}), px = b.type === 'market' ? mkt : Math.max(mkt, +b.price || 0), val = (+b.qty) * px;
    if (!(val > 0)) throw new Error('Positionswert unklar – Order nicht gesendet');
    { const sl = +b.sl, ent = b.type === 'market' ? mkt : (+b.price || mkt), d = b.mode === 'spot' ? 1 : (+b.dir < 0 ? -1 : 1); // Stop-Pflicht auch für Spot (Stop überwacht der Server)
      if (b.sl == null || b.sl === '' || !(sl > 0)) throw new Error('Live: Stop-Loss ist Pflicht');
      if (d > 0 ? sl >= ent : sl <= ent) throw new Error('Live: Stop-Loss liegt auf der falschen Seite des Einstiegs'); }
    if (val > L.usd * 1.001) throw new Error(`Live-Grenze: max. $${L.usd} Positionswert pro Trade (diese Order: $${val.toFixed(2)})`);
    if (b.mode !== 'spot' && (+b.lev || 1) > L.lev) throw new Error(`Live-Grenze: max. ${L.lev}× Hebel`);
    if (bx.pos.filter(q => q.kind === 'hand').length >= L.pos) throw new Error(`Live-Grenze: max. ${L.pos} offene Live-Positionen/Orders`);
  }
  if (op === 'open' || op === 'add') { const cfg0 = await KV.get('bxcfg', 'json') || {}; if (bxLocked(cfg0, now)) throw new Error(`Tagesverlust-Grenze erreicht (−${String(cfg0.lock.loss).replace('.', ',')} %) – neue Orders erst ab Mitternacht wieder möglich`); }
  if (op === 'open') {
    const code = String(b.code || ''), mode = b.mode === 'spot' ? 'spot' : 'fut', dir = mode === 'spot' ? 1 : (+b.dir < 0 ? -1 : 1);
    if (!/^[A-Z0-9]{3,24}$/.test(code)) throw new Error('Symbol fehlt');
    if (!['market', 'limit', 'stop'].includes(b.type)) throw new Error('Diese Order-Art geht bei Bybit (noch) nicht – Market, Limit oder Stop-Order wählen');
    const id = now, sl0 = +b.sl, tps = (b.tps || []).filter(t => isFinite(+t.p) && +t.pct > 0).slice(0, 3).map(t => ({ p: +t.p, pct: +t.pct }));
    const trig = ['LastPrice', 'MarkPrice', 'IndexPrice'].includes(b.trig) ? b.trig : 'LastPrice', tif = ['GTC', 'IOC', 'FOK', 'PostOnly'].includes(b.tif) ? b.tif : 'GTC';
    const p = { trig, kind: 'hand', mode, id, sym: b.sym, code, label: (b.sym || code) + (mode === 'spot' ? ' Spot' : ''), dir, tps, be: !!b.be, trail: Math.max(0, +b.trail || 0), t0: now, type: b.type, hits: 0, risk$: +b.risk || 0, strat: b.strat || null };
    if (mode === 'fut') {
      if (bx.pos.some(q => q.code === code && q.mode !== 'spot')) throw new Error('Auf diesem Paar läuft schon eine Bybit-Position oder Order (Bot oder Hand) – erst schließen/stornieren');
      const pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', symbol: code }); if ((pl.list || []).some(x => bxNum(x.size, 0) > 0)) throw new Error('Bei Bybit ist auf diesem Paar schon eine Position offen');
      if (!isFinite(sl0)) throw new Error('Stop-Loss fehlt');
      const ins = await bxInstr(env, code), qty = bxFloor(+b.qty, ins.step); if (!(qty >= ins.min)) throw new Error(`Menge ${qty} unter Bybit-Minimum ${ins.min}`);
      const lev = Math.max(1, Math.min(Math.floor(+b.lev || 1), BX_LEV_MAX, Math.floor(ins.maxLev)));
      try { await bxCall(env, 'POST', '/v5/position/set-leverage', { category: 'linear', symbol: code, buyLeverage: String(lev), sellLeverage: String(lev) }); } catch (e) { if (e.code !== 110043) throw e; }
      const sl = bxRnd(sl0, ins.tick, -dir), body = { category: 'linear', symbol: code, side: dir > 0 ? 'Buy' : 'Sell', orderType: 'Market', qty: bxS(qty, ins.step), stopLoss: bxS(sl, ins.tick), slTriggerBy: trig, tpslMode: 'Full', positionIdx: 0, orderLinkId: 'wh' + id };
      if (b.type === 'limit') { body.orderType = 'Limit'; body.price = bxS(bxRnd(+b.price, ins.tick, 0), ins.tick); body.timeInForce = tif; }
      if (b.type === 'stop') { body.triggerPrice = bxS(bxRnd(+b.price, ins.tick, 0), ins.tick); body.triggerDirection = dir > 0 ? 1 : 2; body.triggerBy = trig; }
      const r = await bxCall(env, 'POST', '/v5/order/create', body);
      Object.assign(p, { oid: r.orderId, qty0b: qty, step: ins.step, tick: ins.tick, min: ins.min, levB: lev, lev, sl, entry: +b.price || null, filled: false });
      if (b.type === 'market') {
        try { const pl2 = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', symbol: code }); const x = (pl2.list || []).find(y => bxNum(y.size, 0) > 0); if (x) { p.entry = bxNum(x.avgPrice, p.entry); p.filled = true; p.t0 = now; } } catch (_) {}
        if (p.filled) res.warn = await bxPlaceTPs(env, p, qty);
      }
      bx.pos.push(p); res.pos = p;
      ev.push({ title: `🟠 Bybit Demo: ${p.label} ${dir > 0 ? 'Long' : 'Short'} ${p.filled ? 'eröffnet' : b.type === 'limit' ? '– Limit-Order liegt' : '– Stop-Order liegt'}`, body: `${p.filled ? '@ ' + deNum(p.entry) : 'bei ' + deNum(+b.price)} · ${qty} Stk. · ${lev}× · Stop ${deNum(sl)}`, sym: p.sym });
    } else {
      if (bx.pos.some(q => q.code === code && q.mode === 'spot')) throw new Error('Für diesen Coin läuft schon ein Spot-Trade – erst verkaufen/stornieren');
      const ins = await bxInstrSpot(env, code), qty = bxFloor(+b.qty, ins.step);
      const ref = b.type === 'market' ? +b.ref : +b.price; if (!(qty > 0) || qty < ins.min || qty * ref < ins.minAmt) throw new Error(`Menge zu klein für Bybit (min. ${ins.min} ${ins.base} bzw. ${ins.minAmt} USDT)`);
      const body = { category: 'spot', symbol: code, side: 'Buy', orderType: 'Market', qty: bxS(qty, ins.step), marketUnit: 'baseCoin', orderLinkId: 'wh' + id };
      if (b.type === 'limit') { body.orderType = 'Limit'; body.price = bxS(bxRnd(+b.price, ins.tick, 0), ins.tick); body.timeInForce = tif; delete body.marketUnit; }
      if (b.type === 'stop') { body.orderFilter = 'StopOrder'; body.triggerPrice = bxS(bxRnd(+b.price, ins.tick, 0), ins.tick); }
      const r = await bxCall(env, 'POST', '/v5/order/create', body);
      Object.assign(p, { oid: r.orderId, step: ins.step, tick: ins.tick, min: ins.min, minAmt: ins.minAmt, base: ins.base, sl: isFinite(sl0) ? sl0 : null, entry: ref, filled: false, qtyAsk: qty });
      bx.pos.push(p); res.pos = p;
      if (b.type === 'market') { const log = m => res.warn = [...(res.warn || []), m]; await bxSpotRun(env, bx, p, now, ev, log); }
      if (!p.filled) ev.push({ title: `🟠 Bybit Demo: Spot-Kauf ${ins.base} ${b.type === 'market' ? 'gesendet' : 'liegt'}`, body: `${qty} ${ins.base}${b.type !== 'market' ? ' bei ' + deNum(+b.price) : ''}`, sym: p.sym });
    }
  } else {
    const p = find();
    // Position, die der Server nicht kennt (z. B. direkt bei Bybit eröffnet): trotzdem schließen / halb schließen
    if (!p && (op === 'close' || op === 'part') && b.mode !== 'spot' && /^[A-Z0-9]{2,20}USDT$/.test(String(b.code || ''))) {
      const code = String(b.code), ins = await bxInstr(env, code), pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', symbol: code }), x = (pl.list || []).find(y => bxNum(y.size, 0) > 0);
      if (!x) throw new Error('Keine offene Position bei Bybit');
      const sz = bxNum(x.size, 0), q = op === 'close' ? sz : bxFloor(sz * Math.min(1, Math.max(.05, +b.pct || .5)), ins.step); if (!(q >= ins.min)) throw new Error('Teil zu klein');
      await bxCall(env, 'POST', '/v5/order/create', { category: 'linear', symbol: code, side: x.side === 'Buy' ? 'Sell' : 'Buy', orderType: 'Market', qty: bxS(q, ins.step), reduceOnly: true, positionIdx: +x.positionIdx || 0 });
      if (op === 'close') { try { await bxCall(env, 'POST', '/v5/order/cancel-all', { category: 'linear', symbol: code }); } catch (_) {} }
      try { await new Promise(r => setTimeout(r, 1500)); if (await bxExtBook(env, bx, now, now - 5 * 60e3, code, op === 'close' ? 'Von Hand geschlossen' : 'Von Hand teilweise geschlossen')) await bxSave(KV, bx); } catch (_) {}
      ev.push({ title: `🟠 Bybit Demo: ${code} ${op === 'close' ? 'geschlossen' : 'teilweise geschlossen'}`, body: `${q} Stk. zum Marktpreis · von dir`, sym: code.replace(/USDT$/, '/USDT') });
      return { ok: true, events: ev.map(e => e.title + ' · ' + e.body) };
    }
    if (!p) throw new Error('Position/Order nicht gefunden – evtl. schon geschlossen');
    const cat = p.mode === 'spot' ? 'spot' : 'linear';
    if (op === 'amend') { // Preis einer wartenden Einstiegs-Order ändern
      if (env.__live && !liveOn(env)) throw new Error('Live-Handel ist auf dem Server gesperrt');
      if (p.filled) throw new Error('Order ist schon ausgeführt');
      const tick = p.tick || (cat === 'spot' ? (await bxInstrSpot(env, p.code)).tick : (await bxInstr(env, p.code)).tick), px = bxRnd(+b.price, tick, 0); if (!Number.isFinite(px) || !(px > 0) || !['number','string'].includes(typeof b.price)) throw new Error('Preis fehlt');
      const body = { category: cat, symbol: p.code, orderId: p.oid }; if (p.type === 'stop') body.triggerPrice = bxS(px, tick); else body.price = bxS(px, tick);
      // Kein Market-Ersatz: Bis zur bestätigten Stornierung kann das alte Limit noch füllen.
      if (b.cross) throw new Error('Über den Markt gezogen – keine Ersatzorder. Bestehende Order bei Bybit prüfen.');
      if (env.__live) await bxCheckAmend(env, bx, p, b, cat, px, now);
      const ack = await bxAmendSafe(env, cat, p, body);
      if (!p.oid || ack?.orderId !== p.oid) throw new Error('Änderung unbestätigt – Order bei Bybit prüfen');
      const current = await bxOrderStatus(env, cat, p.code, 'wh' + p.id);
      if (!bxReadEntry(p, current) || p.entry !== px) res.warn = ['Preisänderung nicht bestätigt – bei Bybit prüfen'];
      ev.push({ title: `🟠 Bybit Demo: Änderung ${p.label} angefordert`, body: 'Preis ' + deNum(px) + ' · Status bei Bybit prüfen', sym: p.sym });
    } else if (op === 'lclose') { // Position per Limit-Order (Reduce-Only) schließen
      if (!p.filled && p.kind === 'hand') throw new Error('Order ist noch nicht ausgeführt');
      const pct = Math.min(1, Math.max(.05, +b.pct || 1)); p.lcs = p.lcs || []; const n = (p.lcn = (p.lcn || 0) + 1);
      if (cat === 'linear') {
        const pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', symbol: p.code }); const x = (pl.list || []).find(y => bxNum(y.size, 0) > 0); if (!x) throw new Error('Keine offene Position bei Bybit');
        const ins = await bxInstr(env, p.code), dir = x.side === 'Buy' ? 1 : -1, px = bxRnd(+b.price, ins.tick, 0), q = bxFloor(bxNum(x.size, 0) * pct, ins.step); if (!(q >= ins.min)) throw new Error('Menge zu klein'); if (!(px > 0)) throw new Error('Preis fehlt');
        let r; try { r = await bxCall(env, 'POST', '/v5/order/create', { category: 'linear', symbol: p.code, side: dir > 0 ? 'Sell' : 'Buy', orderType: 'Limit', qty: bxS(q, ins.step), price: bxS(px, ins.tick), timeInForce: 'GTC', reduceOnly: true, positionIdx: 0, orderLinkId: 'wl' + p.id + 'n' + n }); }
        catch (e) { throw new Error(/reduce|110017|exceed/i.test(e.message) ? 'Zusammen mit den Zielen wäre das mehr als die Position – kleineren Anteil wählen oder erst Ziele ändern' : e.message); }
        p.lcs.push({ oid: r.orderId, p: px, q });
      } else {
        const f = await bxSpotFills(env, p), rem = bxFloor(Math.max(0, p.qtyNet - f.sq), p.step), q = bxFloor(rem * pct, p.step), px = bxRnd(+b.price, p.tick, 0); if (!(q > 0) || q * px < (p.minAmt || 0)) throw new Error('Menge zu klein für Bybit');
        if ((p.tps || []).some(t => t.oid && !t.hit)) { await bxCancelTPs(env, p); p.tps = []; res.warn = ['Deine Ziele wurden dafür entfernt (Spot-Coins können nur einmal zum Verkauf liegen)']; }
        const r = await bxCall(env, 'POST', '/v5/order/create', { category: 'spot', symbol: p.code, side: 'Sell', orderType: 'Limit', qty: bxS(q, p.step), price: bxS(px, p.tick), timeInForce: 'GTC', orderLinkId: 'wh' + p.id + 'L' + n });
        p.lcs.push({ oid: r.orderId, p: px, q });
      }
      ev.push({ title: `🟠 Bybit Demo: ${p.label} Limit-Schließen liegt`, body: `${Math.round(pct * 100)} % bei ${deNum(+b.price)}`, sym: p.sym });
    } else if (op === 'lcx') { // Limit-Schließen stornieren
      const o = (p.lcs || []).find(z => z.oid === b.oid); if (!o) throw new Error('Order nicht gefunden');
      try { await bxCall(env, 'POST', '/v5/order/cancel', { category: cat, symbol: p.code, orderId: o.oid }); } catch (e) { if (!/110001|not exist|too late/i.test(e.message)) throw e; }
      p.lcs = p.lcs.filter(z => z !== o); ev.push({ title: `🟠 Bybit Demo: Limit-Schließen ${p.label} storniert`, body: 'von dir', sym: p.sym });
    } else if (p.mode === 'spot') {
      if (op === 'cancel' && !p.filled) { await bxCancelSafe(env, 'spot', p); bx.pos = bx.pos.filter(q => q !== p); await bxDead(KV, [p.id]); ev.push({ title: `🟠 Bybit Demo: Spot-Kauf ${p.base} storniert`, body: 'von dir', sym: p.sym }); }
      else if (op === 'close' || op === 'part') { if (!p.filled) throw new Error('Kauf ist noch nicht ausgeführt – stornieren'); const f = await bxSpotFills(env, p), rem = Math.max(0, p.qtyNet - f.sq); p.closing = op === 'close' ? 'Von Hand verkauft' : null; await bxSpotSell(env, p, op === 'close' ? rem : rem * Math.min(1, Math.max(.05, +b.pct || .5))); await bxSpotRun(env, bx, p, now, ev, () => {}); }
      else if (op === 'sl') { const v = +b.price; if (env.__live && !(v > 0)) throw new Error('Live: Stop-Loss ist Pflicht – verschieben ja, entfernen nein'); p.sl = isFinite(v) && v > 0 ? v : null; }
      else if (op === 'be') { if (!p.filled) throw new Error('Noch nicht gekauft'); p.sl = p.entry; }
      else if (op === 'tp' && !p.filled) { p.tps = (b.tps || []).filter(t => isFinite(+t.p) && +t.pct > 0).slice(0, 3).map(t => ({ p: +t.p, pct: +t.pct })); ev.push({ title: `🟠 Bybit Demo: Ziele ${p.label} geändert`, body: 'gelten nach dem Kauf: ' + p.tps.map(t => deNum(t.p)).join(' / '), sym: p.sym }); }
      else if (op === 'tp') { if (!p.filled) throw new Error('Noch nicht gekauft'); await bxCancelTPs(env, p); p.tps = (b.tps || []).filter(t => isFinite(+t.p) && +t.pct > 0).slice(0, 3).map(t => ({ p: +t.p, pct: +t.pct })); const f = await bxSpotFills(env, p); const rem = bxFloor(Math.max(0, p.qtyNet - f.sq), p.step); p.hits = 0; p.tqBase = -f.tq; res.warn = await bxPlaceTPs(env, p, rem); }
      else throw new Error('Unbekannte Aktion');
    } else if (!p.filled && (op === 'sl' || op === 'tp')) { // wartende Futures-Order: Stop direkt an der Order ändern, Ziele gelten nach Ausführung
      if (op === 'sl') { const tick = p.tick || (await bxInstr(env, p.code)).tick, want = bxRnd(+b.price, tick, -p.dir); if (!(want > 0)) throw new Error('Preis fehlt'); await bxAmendSafe(env, 'linear', p, { category: 'linear', symbol: p.code, orderId: p.oid, stopLoss: bxS(want, tick) }); p.sl = want; ev.push({ title: `🟠 Bybit Demo: Stop ${p.label} geändert`, body: 'Order wartet · Stop ' + deNum(want), sym: p.sym }); }
      else { p.tps = (b.tps || []).filter(t => isFinite(+t.p) && +t.pct > 0).slice(0, 3).map(t => ({ p: +t.p, pct: +t.pct })); ev.push({ title: `🟠 Bybit Demo: Ziele ${p.label} geändert`, body: 'gelten nach Ausführung: ' + p.tps.map(t => deNum(t.p)).join(' / '), sym: p.sym }); }
    } else {
      const pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', symbol: p.code }); const x = (pl.list || []).find(y => bxNum(y.size, 0) > 0);
      const takeover = () => { if (p.kind !== 'hand' && !p.manual) { p.manual = true; ev.push({ title: `✋ Bybit Demo: ${p.label} von dir übernommen`, body: 'Stop und Ziele dieser Bot-Position steuerst ab jetzt du – der Bot handelt neue Signale normal weiter', sym: p.sym }); } };
      if (op === 'add') { // ＋ Aufstocken zum Marktpreis – nur Demo, nur eigene Positionen, Stop Pflicht
        if (env.__live) throw new Error('Aufstocken geht nur im Demo');
        if (p.kind !== 'hand' || !p.filled) throw new Error('Aufstocken geht nur bei offenen Positionen von Hand');
        if (p.close || p.closing) throw new Error('Position wird gerade geschlossen');
        const aid = String(b.aid || ''); if (!/^[a-z0-9]{6,24}$/i.test(aid)) throw new Error('App ist veraltet – bitte neu laden');
        if ((p.addL || []).includes(aid)) throw new Error('Dieses Aufstocken wurde schon gesendet – Position prüfen');
        if (p.addP) throw new Error('Das letzte Aufstocken wird noch geprüft – bitte 1 Minute warten');
        if (!x || (x.side === 'Buy' ? 1 : -1) !== p.dir) throw new Error('Keine passende offene Position bei Bybit');
        const ins = await bxInstr(env, p.code), q0 = bxNum(x.size, 0), sl = bxNum(x.stopLoss, 0), mark = bxNum(x.markPrice, 0), qty = bxFloor(+b.qty, ins.step), lev = Math.max(1, bxNum(x.leverage, 1));
        if (!(sl > 0)) throw new Error('Erst einen Stop setzen, dann aufstocken');
        if (!(mark > 0) || p.dir * (mark - sl) <= 0) throw new Error('Kurs liegt schon am Stop – nicht aufgestockt');
        if (!(Math.abs(bxNum(b.size, 0) - q0) < ins.step / 2)) throw new Error('Die Position hat sich inzwischen geändert – Vorschau neu öffnen');
        if (!(+b.ref > 0) || Math.abs(mark / +b.ref - 1) > .01) throw new Error('Der Kurs hat sich stark bewegt – Vorschau neu öffnen');
        if (!(qty >= ins.min)) throw new Error(`Menge zu klein – Bybit verlangt mindestens ${deNum(ins.min)}`);
        { const w = ((await bxCall(env, 'GET', '/v5/account/wallet-balance', { accountType: 'UNIFIED' })).list || [])[0] || {}, av = bxNum(w.totalAvailableBalance, 0); if (av > 0 && qty * mark / lev > av) throw new Error(`Nicht genug freies Guthaben (frei ${bxMoney(av).slice(1)})`); }
        p.step = p.step || ins.step; p.tick = p.tick || ins.tick; p.min = p.min || ins.min;
        p.addN = (p.addN || 0) + 1; p.addP = { link: 'wh' + p.id + 'a' + p.addN, t: now, q0, ref: mark, sl }; p.addL = [...(p.addL || []), aid].slice(-10);
        await bxSave(KV, bx); // erst merken, dann senden
        try { await bxCall(env, 'POST', '/v5/order/create', { category: 'linear', symbol: p.code, side: p.dir > 0 ? 'Buy' : 'Sell', orderType: 'Market', qty: bxS(qty, ins.step), positionIdx: 0, orderLinkId: p.addP.link }); }
        catch (e) { if (e.code != null && ![10000, 10016, 10019, 110072].includes(e.code) && !/duplicate/i.test(e.message)) { delete p.addP; p.addL = p.addL.filter(q => q !== aid); await bxSave(KV, bx); throw e; } } // ohne klare Absage von Bybit (auch „Kennung doppelt“ = erste Sendung kam an): unten nachsehen
        let r; try { r = await bxAddDone(env, p, now, 6); } catch (_) { r = { wait: true }; }
        if (r.wait) res.warn = ['Bybit hat noch nicht bestätigt – der Server prüft es jede Minute nach. Nicht nochmal senden.'];
        else if (r.none) { p.addL = p.addL.filter(q => q !== aid); await bxSave(KV, bx); throw new Error('Bybit hat die Order nicht ausgeführt – Position unverändert'); }
        else { if (r.warn.length) res.warn = r.warn; ev.push({ title: `🟠 Bybit Demo: ${p.label} aufgestockt`, body: `+${deNum(r.got)} Stk. @ ${deNum(r.px)}${r.got < qty - ins.step / 2 ? ' (nur teilweise ausgeführt)' : ''} · Einstieg jetzt ${deNum(p.entry)} · Stop ${deNum(p.sl)}`, sym: p.sym }); }
      }
      else if (op === 'cancel' && !p.filled) { await bxCancelSafe(env, 'linear', p); bx.pos = bx.pos.filter(q => q !== p); await bxDead(KV, [p.id]); ev.push({ title: `🟠 Bybit Demo: Order ${p.label} storniert`, body: 'von dir', sym: p.sym }); }
      else if (op === 'close') { if (!x) throw new Error('Keine offene Position bei Bybit'); await bxClose(env, p, x, 'Von Hand geschlossen'); try { if (await bxBook(env, bx, p, now, ev)) { try { await bxCall(env, 'POST', '/v5/order/cancel-all', { category: 'linear', symbol: p.code }); } catch (_) {} } } catch (_) {} }
      else if (op === 'part') { if (!x) throw new Error('Keine offene Position bei Bybit'); const q = bxFloor(bxNum(x.size, 0) * Math.min(1, Math.max(.05, +b.pct || .5)), p.step); if (!(q >= p.min)) throw new Error('Teil zu klein'); await bxCall(env, 'POST', '/v5/order/create', { category: 'linear', symbol: p.code, side: p.dir > 0 ? 'Sell' : 'Buy', orderType: 'Market', qty: bxS(q, p.step), reduceOnly: true, positionIdx: 0 }); ev.push({ title: `🟠 Bybit Demo: ${p.label} teilweise geschlossen`, body: `${q} Stk. verkauft`, sym: p.sym }); p.partQ = (p.partQ || 0) + q; }
      else if (op === 'sl' || op === 'be') { if (!x) throw new Error('Keine offene Position bei Bybit'); takeover(); const want = bxRnd(op === 'be' ? bxNum(x.avgPrice, p.entry) : +b.price, p.tick, -p.dir); if (!(want > 0)) throw new Error('Stop-Preis fehlt oder ist ungültig – Stop bleibt wie er ist'); await bxCall(env, 'POST', '/v5/position/trading-stop', { category: 'linear', symbol: p.code, stopLoss: bxS(want, p.tick), slTriggerBy: p.trig || 'LastPrice', tpslMode: 'Full', positionIdx: 0 }); p.sl = want; }
      else if (op === 'tp') { if (!x) throw new Error('Keine offene Position bei Bybit'); takeover(); await bxCancelTPs(env, p); p.tps = (b.tps || []).filter(t => isFinite(+t.p) && +t.pct > 0).slice(0, 3).map(t => ({ p: +t.p, pct: +t.pct })); p.qty0b = bxNum(x.size, 0); p.hits = 0; p.hitsSeen = 0; p.partQ = 0; res.warn = await bxPlaceTPs(env, p, bxNum(x.size, 0)); }
      else throw new Error('Unbekannte Aktion');
    }
  }
  bxInb(env, bx, ev, now); bx.w = now; await bxSave(KV, bx);
  for (const e of ev.slice(0, 3)) await bxPush(env, e.title, e.body, e.sym);
  res.events = ev.map(e => e.title + ' · ' + e.body);
  return res;
}

const bxDay = t => new Intl.DateTimeFormat('sv-SE', { timeZone: 'Europe/Berlin' }).format(new Date(t));
const bxLim = cfg => cfg.dayLim == null ? 3 : cfg.dayLim;
const bxLocked = (cfg, now) => !!(cfg.lock && cfg.lock.d === bxDay(now));
function bxClearDayLock(cfg) {
  // Alte Tagessperren schrieben denselben Zeitstempel in lock.t und kill.
  // Nur diesen Fall trennen; Schließaufträge für ältere Positionen gelten weiter.
  if (cfg.dayKill == null && Number.isSafeInteger(cfg.lock.t) && cfg.lock.t > 0 && cfg.kill === cfg.lock.t) {
    cfg.dayKill = cfg.kill;
    delete cfg.kill;
  }
  cfg.lock = null;
}
// 🔒 Lauf-Sperre: nie zwei Bot-Läufe/Handaktionen gleichzeitig auf demselben Konto (sonst doppelte Orders oder überschriebener Stand)
const LOCKS = {};
// Sperre für Bot-Lauf/Hand-Order. prio (Hand-Order): ist die Sperre belegt, meldet sich die Order als „wartet“ an –
// dann startet kein neuer Bot-Lauf, bis sie dran war (Anmeldung gilt 30 s). Kein await → im Durable Object atomar.
function lockGet(L, k, own, now, ttl, prio) {
  const c = L[k], w = L[k + '#w'], wOther = w && w.own !== own && w.exp > now;
  if (c && c.own !== own && c.exp > now) { if (prio && !wOther) L[k + '#w'] = { own, exp: now + 30e3 }; return false; }
  if (wOther) return false;
  L[k] = { own, exp: now + ttl }; if (w && w.own === own) delete L[k + '#w']; return true;
}
async function runLock(env, k, own, op, ttl, prio) {
  if (env.BYEU) { try { const stub = env.BYEU.get(env.BYEU.idFromName('eu1'), { locationHint: 'weur' }); const r = await stub.fetch('https://eu/lock', { method: 'POST', body: JSON.stringify({ k, own, op, ttl, prio: !!prio }) }); const j = await r.json(); if (j && typeof j.ok === 'boolean') return j.ok; } catch (_) {} }
  const now = Date.now(), L = LOCKS[k];
  if (op === 'get') return lockGet(LOCKS, k, own, now, ttl, prio);
  if (L && L.own === own) delete LOCKS[k]; return true;
}
async function withLock(env, opt, fn) {
  const own = Math.random().toString(36).slice(2) + Date.now().toString(36), k = (env.__live ? 'L:' : '') + 'bxrun';
  let got = await runLock(env, k, own, 'get', 55e3, opt.prio);
  for (let i = 0; !got && i < (opt.wait || 0); i++) { await new Promise(r => setTimeout(r, 1000)); got = await runLock(env, k, own, 'get', 55e3, opt.prio); }
  if (!got) return null;
  if (opt.tm) opt.tm.wait = Date.now() - opt.tm.t0;
  try { return { r: await fn() }; } finally { try { await runLock(env, k, own, 'del', 0); } catch (_) {} }
}
async function bxStop(env, op = 'read', epoch) {
  const stub = env.BYEU.get(env.BYEU.idFromName('eu1'), { locationHint: 'weur' });
  const r = await stub.fetch('https://eu/bot-stop', { method: 'POST', body: JSON.stringify({ op, epoch }) });
  const s = await r.json();
  if (!r.ok || s.ok !== true || !Number.isSafeInteger(s.epoch) || s.epoch < 0 || typeof s.active !== 'boolean' ||
      (op === 'kill' && !s.active) || (op === 'release' && (s.active || s.epoch !== epoch + 1))) throw new Error('Not-Aus nicht bestätigt – Status aktualisieren');
  return s;
}
async function bxRun(env, opt = {}) { const x = await withLock(env, opt, () => bxRun0(env, opt)); return x ? x.r : { skip: 'busy' }; }
// ⏱ Bot-Durchgang länger als 4 s → Aufteilung ins Fehler-Protokoll (höchstens alle 20 Min.; der längste Lauf dazwischen zählt)
// mehrere Aufgaben gleichzeitig, höchstens n auf einmal
async function bxPool(items, n, fn) { let i = 0; await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) { const it = items[i++]; await fn(it); } })); }
async function bxRunSlow(env, T0, TS, live) { // Zeitpunkt des letzten Eintrags im Speicher – jede Server-Instanz sieht ihn
  const ms = Date.now() - T0; if (ms < 8000) return; const KV = env.WDESK, k = live ? 'L:bxrs' : 'bxrs';
  try { const o = (await KV.get(k, 'json')) || {}; if (Date.now() - (o.t || 0) < 20 * 60e3) return; await KV.put(k, JSON.stringify({ t: Date.now() })); } catch (_) { return; }
  const m = { ms, TS, live }, f = v => (v / 1e3).toFixed(1).replace('.', ',') + ' s';
  elogPush('server', `Bot-Lauf${m.live ? ' (LIVE)' : ''} langsam: ${f(m.ms)} – ` + Object.entries(m.TS).filter(([, v]) => v >= 200).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${f(v)}`).join(' · '));
}
async function bxRun0(env, opt = {}) {
  const T0R = Date.now(), TS = {}; let tl = T0R; const mk = k => { const t = Date.now(); TS[k] = (TS[k] || 0) + t - tl; tl = t; };
  const KV = env.WDESK; if (!KV) return { skip: 'nokv' };
  if (!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET)) return { skip: 'nokey' };
  const now = opt.now || Date.now(), t0run = Date.now();
  const [{ bx, cfg }, mp0, cp0, tf0] = await Promise.all([bxLoad(KV), env.__live ? null : KV.get('mpcfg', 'json'), env.__live ? null : KV.get('cpcfg', 'json'), env.__live ? null : KV.get('tfcfg', 'json')]); // alle Einstellungen gleichzeitig lesen
  const stop = env.__live ? null : await bxStop(env).catch(() => null);
  const blocked = !stop || stop.active;
  // Je Lauf eigenes Objekt: keine Weitergabe zwischen parallelen Läufen oder an Live.
  if (!blocked) env = Object.assign(Object.create(env), { __botEpoch: stop.epoch });
  const run = blocked ? [] : Object.values(cfg.bots).filter(b => b.state === 'run' && b.type === 'elliott');
  const mpc = env.__live ? {} : (mp0 || {}), mpOn = Object.values(mpc).some(c => c && c.on);
  const cpc = env.__live ? {} : (cp0 || {}), cpOn = !!(cpc.on && (cpc.wallets || []).length);
  const tfc = env.__live ? tfCfg() : tfCfg(tf0), tfOn = tfc.on;
  if (!run.length && !mpOn && !cpOn && !tfOn && !bx.pos.length && !bx.hist.some(e => e.mode === 'spot' && !e.fix && e.entry > 0 && e.qty > 0 && e.pnl < -0.5 * e.entry * e.qty)) return { skip: 'nobots' };
  // flüchtige Werte (letzter Kurs, nachgezogener Stop – den kennt Bybit selbst) lösen kein Speichern aus
  const sig = () => JSON.stringify(bx, (k, v) => (k === 'lastPx' || k === 'sl' || k === 'w' || k === 'extT' || k === 'hl') ? undefined : v);
  const before = sig(), beforeNL = JSON.stringify(bx, (k, v) => (k === 'lastPx' || k === 'sl' || k === 'w' || k === 'extT' || k === 'hl' || k === 'last') ? undefined : v), ev = [], res = { pos: [], ent: [] }, kvc = {};
  const log = m => { bx.err.unshift({ t: now, m }); if (bx.err.length > 20) bx.err.length = 20; elogPush('bot', (env.__live ? '[LIVE] ' : '') + m, /order|stop|abgelehnt|fehlgeschlagen|insufficient|margin|nicht gesetzt|rejected/i.test(m)); };
  let wal, pl;
  mk('Speicher lesen');
  try { wal = await bxCall(env, 'GET', '/v5/account/wallet-balance', { accountType: 'UNIFIED' }); pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', settleCoin: 'USDT', limit: '200' }); }
  catch (e) {
    // Cloudflare lässt Hintergrund-Läufe auch in Ländern laufen, die Bybit sperrt (403) → einzelne Aussetzer sind normal.
    // Sparsam speichern (KV-Limit): Fehlerstand höchstens alle 30 Min., Warnung + Push erst nach 45 Min. ohne Verbindung.
    res.err = e.message; const is403 = /HTTP 403/.test(e.message); let dirty = false;
    if (!bx.failT || now - bx.failT > 30 * 60e3) { bx.failT = now; bx.failMsg = e.message; dirty = true; }
    if (!is403 && bx.lastErr !== e.message) { bx.lastErr = e.message; log('Bybit: ' + e.message); dirty = true; }
    if (bx.okT && now - bx.okT > 45 * 60e3 && !bx.failPushed) { bx.failPushed = true; dirty = true; await bxPush(env, '⚠️ Server erreicht Bybit nicht', `Seit ${Math.round((now - bx.okT) / 60e3)} Min. keine Verbindung (${is403 ? 'Rechenzentrum von Bybit gesperrt' : e.message}). Stop und Ziele liegen weiter bei Bybit.`, null); }
    if (dirty) await bxSave(KV, bx);
    return res;
  }
  if (bx.lastErr) bx.lastErr = null;
  if (bx.failPushed) { bx.failPushed = false; await bxPush(env, '✅ Server erreicht Bybit wieder', 'Die Bybit-Bots laufen weiter.', null); }
  if (!bx.okT || now - bx.okT > 30 * 60e3) bx.okT = now;
  const acc = (wal.list || [])[0] || {}, equity = bxNum(acc.totalEquity, 0); res.equity = equity;
  // Tagesverlust-Grenze: Startguthaben je Tag (Berliner Zeit) merken, bei Überschreiten alles sperren bis Mitternacht
  { const dk = bxDay(now); let cdirty = false;
    if (!bx.day || bx.day.d !== dk) {
      if (cfg.lock && cfg.lock.d !== dk) { bxClearDayLock(cfg); cdirty = true; ev.push({ title: '✅ Neuer Handelstag', body: 'Tagesverlust-Grenze zurückgesetzt · andere Sperren bleiben bestehen', sym: null }); }
      bx.day = { d: dk, eq0: equity, t0: now };
    }
    const lim = bxLim(cfg), loss = bx.day.eq0 > 0 ? (bx.day.eq0 - equity) / bx.day.eq0 * 100 : 0; res.dayLoss = loss;
    if (lim > 0 && !cfg.lock && cfg.lockSkip !== dk && loss >= lim) {
      cfg.lock = { t: now, d: dk, loss: +loss.toFixed(2), eq0: bx.day.eq0, eq: equity }; cfg.dayKill = now; cdirty = true;
      ev.push({ title: `🛑 Tagesverlust-Grenze erreicht (−${loss.toFixed(1).replace('.', ',')} %)`, body: `${bxMoney(equity - bx.day.eq0)} heute · Bybit-Bots gestoppt und Bot-Positionen geschlossen · keine neuen Handorders bis Mitternacht`, sym: null });
    }
    if (cdirty) await KV.put('bxcfg', JSON.stringify(cfg)); }
  // Alte Spot-Buchungen mit fehlendem Verkaufserlös nachträglich korrigieren (max. 2 pro Lauf)
  { let nfix = 0; for (const e of bx.hist) { if (nfix >= 2) break; if (e.mode !== 'spot' || e.fix || !(e.entry > 0) || !(e.qty > 0) || !(e.pnl < -0.5 * e.entry * e.qty) || now - (e.t1 || 0) > 6 * 864e5) continue;
      nfix++; e.fix = 1; try { const code = (cfg.map && cfg.map[e.sym]) || String(e.sym || '').replace('/', ''), f = await bxSpotFills(env, { id: e.id, code, t0: e.t0, base: String(e.sym || '').split('/')[0] });
        if (f.sq > 0) { const old = e.pnl, np = f.sv - f.sfee - e.entry * (f.bq || e.qty); e.pnl = np; e.exit = f.sv / f.sq; if (e.R != null && old) e.R = e.R * np / old; e.fixed = true; log(`Spot-Buchung ${e.sym} korrigiert: ${bxMoney(old)} → ${bxMoney(np)}`); } } catch (_) {} } }
  mk('Bybit: Kontostand + Positionen');
  try { await bxEstFix(env, bx, cfg, now, log); } catch (_) {}
  const bpos = {}; (pl.list || []).forEach(x => { if (bxNum(x.size, 0) > 0) bpos[x.symbol] = x; });
  const pref = 'bybit';
  mk('Spot-Korrektur');
  // 1) laufende Positionen: ausgeführt? geschlossen? Stop nachziehen? Bot gestoppt / Not-Aus?
  await bxPool([...bx.pos], 4, async p => { // Positionen gleichzeitig prüfen (je eigene Münze)
    if (p.mode === 'spot') { try { await bxSpotRun(env, bx, p, now, ev, log); } catch (e) { log(`${p.label}: ${e.message}`); } return; }
    const x = bpos[p.code], sz = x ? bxNum(x.size, 0) : 0, c = cfg.bots[p.bot], hand = p.kind === 'hand';
    try {
      if (!p.filled && hand) { // Limit-/Stop-Order von Hand: warten, bis Bybit füllt oder storniert
        if (sz > 0) { p.filled = true; p.entry = bxNum(x.avgPrice, p.entry); p.t0 = now; ev.push({ title: `🟠 Bybit Demo: ${p.label} ${p.dir > 0 ? 'Long' : 'Short'} ausgeführt`, body: `@ ${deNum(p.entry)} · Stop ${deNum(p.sl)}`, sym: p.sym }); (await bxPlaceTPs(env, p, sz)).forEach(m => log(`${p.label}: ${m}`)); }
        else { const o = await bxOrderStatus(env, 'linear', p.code, 'wh' + p.id); const st = o && o.orderStatus; bxReadEntry(p, o); if (st === 'Cancelled' || st === 'Rejected' || st === 'Deactivated') { bx.pos = bx.pos.filter(q => q !== p); ev.push({ title: `🟠 Bybit Demo: Order ${p.label} storniert`, body: st, sym: p.sym }); } }
        return;
      }
      if (!p.filled) {
        if (sz > 0) { p.filled = true; p.entry = bxNum(x.avgPrice, p.entry); }
        else { if (now - p.t0 > 3 * 60e3) { bx.pos = bx.pos.filter(q => q !== p); log(`${p.label}: Einstieg wurde bei Bybit nicht ausgeführt`); } return; }
      }
      if (p.addP) { const r = await bxAddDone(env, p, now, 1); if (!r.wait) { if (r.got) ev.push({ title: `🟠 Bybit Demo: ${p.label} aufgestockt`, body: `+${deNum(r.got)} Stk. · Einstieg jetzt ${deNum(p.entry)} · Stop ${deNum(p.sl)}`, sym: p.sym }); (r.warn || []).forEach(m => log(`${p.label}: ${m}`)); return; } }
      if (sz <= 0) { p.gone = p.gone || now; if (await bxBook(env, bx, p, now, ev)) { try { await bxCall(env, 'POST', '/v5/order/cancel-all', { category: 'linear', symbol: p.code }); } catch (_) {} } return; }
      const kill = !hand && (stop?.active || (cfg.kill && cfg.kill > p.t0) || (cfg.dayKill && cfg.dayKill > p.t0)), mpP = p.strat === 'mp', cpP = p.strat === 'cp', tfP = p.strat === 'tf';
      if (mpP && !p.close && p.texp && now >= p.texp - 15 * 60e3) p.close = 'Verfall';
      if ((!hand && (cpP ? !cpOn : mpP ? !(mpc[p.mpCur] && mpc[p.mpCur].on) : tfP ? !tfOn : (!c || c.state !== 'run'))) || kill || p.close) { await bxClose(env, p, x, p.close || (kill ? 'Not-Aus' : cpP ? 'Kopieren ausgeschaltet' : tfP ? 'Trendfolger ausgeschaltet' : 'Bot gestoppt')); return; }
      const m = await bxManage(env, p, x, now, pref);
      if (m === 'be') { p.hitsSeen = p.hits; ev.push({ title: `🟠 Bybit Demo: ${p.label}`, body: `Ziel 1 erreicht · Stop auf Einstand ${deNum(p.sl)}`, sym: p.sym }); }
      else if (hand && (p.hits || 0) > (p.hitsSeen || 0)) { p.hitsSeen = p.hits; ev.push({ title: `🟠 Bybit Demo: ${p.label} Ziel ${p.hits} erreicht`, body: `Rest ${deNum(sz)} Stk. läuft weiter`, sym: p.sym }); }
      res.pos.push({ sym: p.sym, dir: p.dir, size: sz, upnl: bxNum(x.unrealisedPnl, 0) });
    } catch (e) { log(`${p.label}: ${e.message}`); }
  });
  mk('Positionen prüfen');
  // 1b) 🎲 Kelly-Bots: Risiko aus Bot-Budget + eigenen Trades, Not-Stopp, Hinweis bei Kelly ≤ 0
  for (const b of run.filter(b => b.kelly && b.kc)) {
    try {
      const s = bx.bots[b.id] || (bx.bots[b.id] = {}); const r = makeEngine({ acct: { bal: 0 }, data: {}, notify: () => {} }).kbCalc(b, s.rs || [], s.pnl || 0, now); s.kr = r;
      if (r.stop) { if (!bxPaused(bx, cfg, b.id)) { bxPause(bx, b.id, r.low !== false && !r.dead ? `Not-Stopp: Bot-Guthaben ${kbM(r.bal)} unter ${r.stp} % vom Budget – Budget ändern oder Gewinn/Verlust prüfen` : r.why, now); if (s.stopN !== s.trades) { s.stopN = s.trades; ev.push({ title: `🛑 Bybit Demo: ${b.label} Elliott-Bot gestoppt`, body: r.dead ? r.why : `Bot-Guthaben ${kbM(r.bal)} unter ${r.stp} % vom Budget ${kbM(r.bud)}`, sym: b.key.slice(8) }); } } }
      if (r.paused && s.kPs !== r.pauseUntil) { s.kPs = r.pauseUntil; ev.push({ title: `⏸ Bybit Demo: ${b.label} – 5 Verluste in Folge`, body: 'Der Bot macht 24 Std. Pause', sym: b.key.slice(8) }); }
      if (r.neg && !s.kNeg) { s.kNeg = 1; ev.push({ title: `🎲 ${b.label}: Kelly ≤ 0`, body: `Der Bot bringt im Schnitt Verlust – er handelt nur noch mit dem Minimum ${r.mn} %. Einstellungen prüfen.`, sym: b.key.slice(8) }); } else if (!r.neg && s.kNeg) s.kNeg = 0;
    } catch (e) { log(`${b.label}: Kelly – ${e.message}`); }
  }
  mk('Kelly');
  // 2) neue Signale der Bybit-Bots (Code aus der App, nur kurz nach Kerzenschluss der jeweiligen Zeiteinheit)
  // Tageslimit der Bybit-Bots (Schutz-Regeln der App): Bot-Verluste heute ≥ Grenze → keine neuen Bot-Trades bis Mitternacht
  let dlb = null;
  if (cfg.dlb > 0 && bx.day && bx.day.eq0 > 0) { const t0 = bx.day.t0 || 0, pl = (bx.hist || []).filter(h => h.bot != null && (h.t1 || 0) >= t0).reduce((a, h) => a + (h.pnl || 0), 0), pc = pl / bx.day.eq0 * 100;
    if (pc <= -cfg.dlb) { dlb = +pc.toFixed(1); if (bx.dlbN !== bx.day.d) { bx.dlbN = bx.day.d; ev.push({ title: `🛑 Bybit-Bots: Tagesverlust ${String(dlb).replace('.', ',')} %`, body: `Grenze ${String(cfg.dlb).replace('.', ',')} % erreicht – keine neuen Bot-Trades bis Mitternacht. Laufende Positionen behalten Stop und Ziele.`, sym: null }); } } }
  bx.botDay = dlb;
  // 📅 Termin-Pause (★★★ USD): Bots eröffnen in diesem Fenster nichts Neues
  let calp = null; { const cc = calCfg(cfg.cal); if (cc && (cc.b > 0 || cc.a > 0) && run.length + (mpOn ? 1 : 0) + (cpOn ? 1 : 0) + (tfOn ? 1 : 0)) { try { calp = calPauseAt(await calEv(), now, cc.b, cc.a); } catch (_) {} } }
  bx.calp = calp;
  const syms = cfg.lock ? [] : [...new Set(run.map(b => b.key.slice(8)))];
  const needOf = y => {
    const code = cfg.map[y]; if (!code) return null;
    const bots = run.filter(b => b.key.slice(8) === y && !bxPaused(bx, cfg, b.id) && !(cfg.kill && !(cfg.bots[b.id].resumeT > cfg.kill)));
    if (!bots.length) return null;
    const TFM = { '5m': 3e5, '15m': 9e5, '1h': 36e5, '4h': 144e5, '1D': 864e5 }, need = new Set();
    // Prüffenster nach Kerzenschluss: ganze 15m-Kerze bzw. 30 Min. – fällt ein Lauf aus (403), klappt es im nächsten (st.lastT verhindert Doppel-Einstiege)
    bots.forEach(b => (b.tfs || []).forEach(tf => { const ms = TFM[tf]; if (!ms) return; const st = (bx.bots[b.id] || {}).st || {}; if (!st[tf] || !st[tf].lastT || now - Math.floor(now / ms) * ms < Math.min(ms, 30 * 60e3)) need.add(tf);
      // feiner Einstieg: kleinere Zeiteinheit mitlesen, solange ein Signal auf Bestätigung wartet
      const L = b.fine && LTF[tf], lm = L && TFM[L]; if (lm && st[tf] && st[tf].pend && now - Math.floor(now / lm) * lm < Math.min(lm, 30 * 60e3)) need.add(L); }));
    return { code, bots, TFM, need };
  };
  // Kursdaten aller Bots gleichzeitig vorab anfordern (vorher nacheinander – das kostete mehrere Sekunden je Minute)
  const PF = {}; for (const y of syms) { const q = needOf(y); if (!q || !q.need.size) continue; PF[q.code + '|1m'] = klines(q.code, '1m', 3, pref).catch(e => ({ err: e.message })); for (const tf of q.need) PF[q.code + '|' + tf] = klines(q.code, tf, 1000, pref).catch(e => ({ err: e.message })); }
  for (const y of syms) {
    const q0 = needOf(y); if (!q0) continue; const { code, bots, TFM, need } = q0;
    if (!need.size) continue;
    try {
      const m1 = await (PF[code + '|1m'] || klines(code, '1m', 3, pref));
      // Kursquelle weg: erst nach 3 Minuten hintereinander melden (einzelne Aussetzer zur vollen Stunde holt der nächste Lauf nach)
      { const kf = bx.kf || (bx.kf = {}); if (m1.err) { kf[y] = (kf[y] || 0) + 1; if (kf[y] === 3) throw new Error(m1.err + ' (seit 3 Min.)'); continue; } if (kf[y]) delete kf[y]; }
      const lb = m1.bars.filter(b => b.t + 60e3 <= now).pop() || m1.bars[m1.bars.length - 1];
      const tfData = {}; for (const tf of need) { const r = await (PF[code + '|' + tf] || klines(code, tf, 1000, pref)); if (!r.err) tfData[tf] = { bars: r.bars, ts: now, sym: y }; }
      const copies = bots.map(b => ({ ...JSON.parse(JSON.stringify(b)), tp1r: false, st: JSON.parse(JSON.stringify((bx.bots[b.id] || {}).st || {})), kr: b.kelly && b.kc ? (bx.bots[b.id] || {}).kr || null : null, krs: (bx.bots[b.id] || {}).rs || [], dlb: dlb, dmx: +cfg.dmax || 0 }));
      const acct = { bal: equity, fee: BX_FEE, pos: [...bx.pos], ord: [], hist: [], bots: copies };
      const sfEv = []; const E = makeEngine({ acct, data: {}, calp, notify: (k, t, bd) => { if (/^🧹/.test(t || '')) sfEv.push({ title: '🟠 Bybit Demo: ' + t, body: bd || '', sym: y }); } });
      E.S.sym = y; E.S.tf = '1m'; E.S.bars = [{ ...lb }]; E.S.tfData = tfData;
      { const uT = new Set(); copies.filter(b => b.ud).forEach(b => (b.tfs || []).forEach(t => { if (need.has(t)) uT.add(t); })); if (uT.size) E.S.ud = await udFor(env, uT, now, pref); }
      const ids = new Set(acct.pos.map(p => p.id));
      E.eBotTick(false);
      copies.forEach(b => { const s = bx.bots[b.id] || (bx.bots[b.id] = {}); s.st = b.st; }); ev.push(...sfEv);
      if (calp && bx.calN !== calp.t && copies.some(b => Object.values(b.st || {}).some(x => x && /Termin-Pause/.test(x.last || '')))) { bx.calN = calp.t; ev.push({ title: `⏸ Bybit-Bots: Termin-Pause`, body: `${calp.n} um ${calHM(calp.t)} – keine neuen Bot-Trades bis ${calHM(calp.u)}. Laufende Positionen behalten Stop und Ziele.`, sym: null }); }
      // Signalwechsel: Bot hat eine Position geschlossen
      for (const p of bx.pos.filter(p => p.sym === y && !acct.pos.includes(p))) {
        p.close = 'Signalwechsel';
        try { await bxClose(env, p, bpos[p.code], 'Signalwechsel'); if (await bxBook(env, bx, p, now, ev)) delete bpos[p.code]; } catch (e) { log(`${p.label}: Schließen fehlgeschlagen – ${e.message}`); }
      }
      for (const np of acct.pos.filter(p => !ids.has(p.id))) {
        const bt = copies.find(b => b.id === np.bot), st = bt && bt.st[np.btf], tg = st && st.last ? st.last.replace(/ eröffnet @.*/, '') : (np.label);
        np.sym = y;
        if (bpos[code] || bx.pos.some(p => p.code === code && p.mode !== 'spot' && !p.close)) { if (st) st.last = tg + ' – übersprungen (Bybit: schon eine Position auf dem Paar)'; continue; }
        if (bx.pos.filter(p => !p.close && !p.gone && p.mode !== 'spot').length >= BX_POS_MAX) { if (st) st.last = tg + ` – übersprungen (max. ${BX_POS_MAX} Bybit-Positionen)`; continue; }
        if (cfg.rmax > 0 && equity > 0) { const rk = q => { const n = q.qtyNet || q.qty0b || q.qty || 0; return q.sl > 0 && q.entry > 0 && n > 0 ? Math.max(0, q.dir * (q.entry - q.sl)) * n : 0; }, tot = bx.pos.filter(q => !q.close && !q.gone).reduce((a, q) => a + rk(q), 0) + rk(np), pc = tot / equity * 100;
          if (pc > cfg.rmax) { if (st) st.last = tg + ` – übersprungen (Gesamtrisiko ${String(+pc.toFixed(1)).replace('.', ',')} % > ${String(cfg.rmax).replace('.', ',')} %)`; continue; } }
        if (!(await kvOK(env, kvc))) { if (st) st.last = tg + ' – übersprungen (Server-Speicher voll oder gestört)'; continue; }
        try {
          const errs = await bxOpen(env, np, code, now); bx.pos.push(np); res.ent.push(y);
          if (!env.__live) { try { const f = await fltEval(env, y, code, np.dir, np.entry); if (f) np.flt = f; } catch (_) {} }
          if (st) st.last = `${tg} eröffnet @ ${deNum(np.entry)} (Bybit)`;
          ev.push({ title: `🟠 Bybit Demo: ${np.label} ${np.dir > 0 ? 'Long' : 'Short'} eröffnet`, body: `@ ${deNum(np.entry)} · ${np.qty0b} Stk. · Hebel ${np.levB}× · Stop ${deNum(np.sl)}${np.tps.length ? ' · Ziel ' + deNum(np.tps[0].p) : ''}`, sym: y });
          errs.forEach(m => log(`${np.label}: ${m}`));
        } catch (e) {
          bxPause(bx, np.bot, e.message, now); if (st) st.last = tg + ' – Order fehlgeschlagen';
          log(`${np.label}: Order fehlgeschlagen – ${e.message}`);
          ev.push({ title: `⚠️ Bybit Demo: Order fehlgeschlagen`, body: `${np.label}: ${e.message} · Bot pausiert`, sym: y });
        }
      }
    } catch (e) { log(`${y}: ${e.message}`); }
  }
  mk('Bots: neue Trades prüfen');
  if (mpOn && calp) { ['BTC', 'ETH'].forEach(cur => { const c = mpc[cur], s = bx.bots['mp-' + cur]; if (c && c.on && s && !bx.pos.some(p => p.strat === 'mp' && p.mpCur === cur)) s.last = `⏸ Termin-Pause bis ${calHM(calp.u)} (${calp.n})`; }); }
  if (!blocked && mpOn && !cfg.lock && !dlb && !calp) { try { await mpRun(env, bx, cfg, mpc, equity, now, ev, log, bpos); } catch (e) { log('Max-Pain-Bot: ' + e.message); } }
  mk('Max-Pain');
  if (!blocked && tfOn && !env.__live) { try { await tfRun(env, bx, cfg, tfc, equity, now, ev, log, bpos, dlb, calp, opt.tf || {}); } catch (e) { log('Trendfolger: ' + e.message); } }
  mk('Trendfolger');
  if (now - (bx.extT || 0) > 10 * 60e3) { try { await bxExtBook(env, bx, now, (bx.extT || now - 3 * 864e5) - 10 * 60e3); bx.extT = now; } catch (e) { log('Verlauf nachbuchen: ' + e.message); } }
  mk('Fremd-Buchungen');
  if (!blocked && cpOn && !env.__live && !cfg.lock) { try { await cpRun(env, bx, cpc, equity, now, ev, log, bpos, dlb, calp); } catch (e) { log('Wallet-Kopie: ' + e.message); } }
  mk('Wallet-Kopie');
  // Positionen, die gerade geschlossen werden sollen (Signalwechsel), sofort schließen
  for (const p of bx.pos.filter(p => p.close && !p.closing)) { try { await bxClose(env, p, bpos[p.code], p.close); } catch (e) { log(`${p.label}: Schließen fehlgeschlagen – ${e.message}`); } }
  res.ms = Date.now() - t0run; res.events = ev.map(e => e.title + ' · ' + e.body);
  bxInb(env, bx, ev, now);
  const sigNL = () => JSON.stringify(bx, (k, v) => (k === 'lastPx' || k === 'sl' || k === 'w' || k === 'extT' || k === 'hl' || k === 'last') ? undefined : v);
  mk('Schließen');
  if (sig() !== before && (sigNL() !== beforeNL || now - (bx.w || 0) > 60e3)) { bx.w = now; await bxSave(KV, bx); } // Status-Text sofort aktuell (Bezahlplan)
  mk('Speichern');
  for (const e of ev.slice(0, 6)) await bxPush(env, e.title, e.body, e.sym);
  mk('Push'); await bxRunSlow(env, T0R, TS, !!env.__live);
  return res;
}

// ================= ⚖️ Optionen + Positionierung: stündliche Schnappschüsse, Max-Pain-Bot, Schatten-Filter =================
const OPMON = { JAN: 0, FEB: 1, MAR: 2, APR: 3, MAY: 4, JUN: 5, JUL: 6, AUG: 7, SEP: 8, OCT: 9, NOV: 10, DEC: 11 };
// Deribit, Bybit und Binance-Futures sperren US-Standorte von Cloudflare → diese Abrufe laufen über den Baustein in Westeuropa (dort, wo du bist)
const OEU = /^https:\/\/(www\.deribit\.com|api\.bybit\.com|api\.bytick\.com|fapi\.binance\.com)\//;
async function oJ(u) {
  const init = { headers: { 'Accept': 'application/json', 'User-Agent': 'wellen-desk' } };
  if (OEU.test(u) && KENV && KENV.BYEU) { const x = await bxFetch(KENV, u, init, 6000); if (!(x.status >= 200 && x.status < 300)) throw new Error('HTTP ' + x.status); return JSON.parse(x.txt); }
  const r = await fetch(u, { ...init, signal: AbortSignal.timeout(6000) }); if (!r.ok) throw new Error('HTTP ' + r.status); return r.json();
}
// Deribit lehnt Rechenzentren oft ab (403) → einmal nach 3 s nachfassen; sonst die letzten guten Daten (max. 6 Std.) nehmen
async function oDeribit(cur, now) {
  const url = `https://www.deribit.com/api/v2/public/get_book_summary_by_currency?currency=${cur}&kind=option`, KV = KENV && KENV.WDESK, ck = 'odrb:' + cur;
  let j = null, e0 = null;
  for (let i = 0; i < 2 && !j; i++) { try { j = await oJ(url); } catch (e) { e0 = e; if (i === 0 && /HTTP (403|429|5\d\d)/.test(e.message || '')) await new Promise(r => setTimeout(r, 3000)); else break; } }
  if (j) {
    const list = []; (j.result || []).forEach(r => { const m = /^([A-Z]+)-(\d{1,2})([A-Z]{3})(\d{2})-([\d.]+)-([CP])$/.exec(r.instrument_name || ''); if (m && OPMON[m[3]] != null && +r.open_interest > 0) list.push([Date.UTC(2000 + +m[4], OPMON[m[3]], +m[2], 8), +m[5], m[6] === 'C', +r.open_interest, +r.underlying_price || 0]); });
    if (KV && list.length) { try { await KV.put(ck, JSON.stringify({ t: now, list })); } catch (_) {} }
    return { list, t: now, old: false };
  }
  if (KV) { try { const c = await KV.get(ck, 'json'); if (c && c.list && c.list.length && now - c.t <= 6 * 36e5) return { list: c.list, t: c.t, old: true }; } catch (_) {} }
  throw e0 || new Error('keine Daten');
}
// offene Optionen von Deribit, Bybit und OKX (Binance braucht je Verfall eine Abfrage – im Server ausgelassen)
async function oLoad(cur, now) {
  const L = [], src = {}, err = {}, old = {}; let dvol = null, spot = 0; const fail = n => e => { err[n] = e && e.message || 'Fehler'; return null; };
  const byJ = async p => { try { return await oJ('https://api.bybit.com' + p); } catch (e) { return oJ('https://api.bytick.com' + p); } };
  const add = (n, exp, k, c, oi, u) => { if (!(exp > now) || !(oi > 0)) return; L.push({ exp, k, c, oi }); src[n] = (src[n] || 0) + oi; if (u > 0 && !spot) spot = u; };
  await Promise.all([
    oDeribit(cur, now).then(D => { if (D.old) old.Deribit = D.t; D.list.forEach(r => add('Deribit', r[0], r[1], r[2], r[3], r[4])); }).catch(fail('Deribit')),
    oJ(`https://www.deribit.com/api/v2/public/get_volatility_index_data?currency=${cur}&start_timestamp=${now - 864e5}&end_timestamp=${now}&resolution=3600`).then(j => { const d = (j.result && j.result.data) || []; if (d.length) dvol = +d[d.length - 1][4]; }).catch(() => null),
    byJ(`/v5/market/tickers?category=option&baseCoin=${cur}`).then(j => ((j.result && j.result.list) || []).forEach(r => { const m = /^([A-Z]+)-(\d{1,2})([A-Z]{3})(\d{2})-([\d.]+)-([CP])(?:-[A-Z]+)?$/.exec(r.symbol || ''); if (m && OPMON[m[3]] != null) add('Bybit', Date.UTC(2000 + +m[4], OPMON[m[3]], +m[2], 8), +m[5], m[6] === 'C', +r.openInterest || 0, +r.underlyingPrice || 0); })).catch(fail('Bybit')),
    oJ(`https://www.okx.com/api/v5/public/open-interest?instType=OPTION&instFamily=${cur}-USD`).then(j => (j.data || []).forEach(x => { const m = /^([A-Z]+)-USD-(\d{2})(\d{2})(\d{2})-([\d.]+)-([CP])$/.exec(x.instId || ''); if (m) add('OKX', Date.UTC(2000 + +m[2], +m[3] - 1, +m[4], 8), +m[5], m[6] === 'C', +x.oiCcy || 0, 0); })).catch(fail('OKX'))
  ]);
  // Kurs notfalls aus den normalen Kursquellen (wenn keine Options-Börse ihn mitliefert)
  if (!spot) { try { const k = await klines(cur + 'USDT', '1m', 2, 'bybit'); if (!k.err) spot = k.bars[k.bars.length - 1].c; } catch (_) {} }
  ['Deribit', 'Bybit', 'OKX'].forEach(n => { if (!src[n] && !err[n]) err[n] = 'keine Daten'; });
  return { L, src, dvol, spot, err, old };
}
function oMaxPain(A) { const ks = [...new Set(A.map(x => x.k))].sort((a, b) => a - b); let best = null, bv = Infinity; for (const X of ks) { let v = 0; for (const o of A) v += o.oi * (o.c ? Math.max(0, X - o.k) : Math.max(0, o.k - X)); if (v < bv) { bv = v; best = X; } } return best; }
function oWalls(A, px) { const K = {}; A.forEach(o => { const z = K[o.k] || (K[o.k] = { k: o.k, c: 0, p: 0 }); o.c ? z.c += o.oi : z.p += o.oi; }); const V = Object.values(K); const cw = V.filter(x => x.k >= px).reduce((b, x) => !b || x.c > b.c ? x : b, null), pw = V.filter(x => x.k <= px).reduce((b, x) => !b || x.p > b.p ? x : b, null); return { cw: cw ? cw.k : null, pw: pw ? pw.k : null }; }
// Top-Trader & Masse (Binance Futures, öffentlich) + Bybit Long/Short aller Nutzer
async function oPosi(sym) {
  const B = 'https://fapi.binance.com/futures/data/', q = `?symbol=${sym}&period=1h&limit=1`, last = j => Array.isArray(j) && j.length ? j[j.length - 1] : null;
  const [tp, ta, gl, tk, by] = await Promise.all([oJ(B + 'topLongShortPositionRatio' + q).catch(() => null), oJ(B + 'topLongShortAccountRatio' + q).catch(() => null), oJ(B + 'globalLongShortAccountRatio' + q).catch(() => null), oJ(B + 'takerlongshortRatio' + q).catch(() => null), oJ(`https://api.bybit.com/v5/market/account-ratio?category=linear&symbol=${sym}&period=1h&limit=1`).catch(() => oJ(`https://api.bytick.com/v5/market/account-ratio?category=linear&symbol=${sym}&period=1h&limit=1`)).catch(() => null)]);
  const f = x => x && isFinite(+x) ? +(+x).toFixed(3) : null, a = last(tp), b = last(ta), c = last(gl), d = last(tk), e = by && by.result && by.result.list && by.result.list[0];
  return { ok: !!(a || e), tp: f(a && a.longShortRatio), tpl: f(a && a.longAccount), ta: f(b && b.longShortRatio), gl: f(c && c.longShortRatio), gll: f(c && c.longAccount), tk: f(d && d.buySellRatio), by: f(e && e.buyRatio) };
}
// ein Schnappschuss je Währung und Stunde (BTC und ETH abwechselnd, damit ein Lauf wenige Abrufe braucht)
async function optRun(env) {
  const KV = env.WDESK; if (!KV) return; const now = Date.now(), T = (await KV.get('osnapT', 'json')) || {};
  const cur = ['BTC', 'ETH'].find(c => !T[c] || now - T[c] >= 3540e3); if (!cur) return;
  T[cur] = now; await KV.put('osnapT', JSON.stringify(T));
  const { L, src, dvol, spot, err, old } = await oLoad(cur, now), P = await oPosi(cur + 'USDT');
  if (!P.ok) err.Positionierung = 'keine Daten';
  for (const [k, v] of Object.entries(err)) elogPush('daten', `${cur} ${k}: ${v}`);
  const tot = L.reduce((s, o) => s + o.oi, 0); let snap = { t: now, cur, px: spot || null, dvol, P, e: Object.keys(err).length ? err : undefined, old: Object.keys(old).length ? old : undefined, by: 'server' };
  if (L.length && spot) {
    const E = {}; L.forEach(o => (E[o.exp] = E[o.exp] || []).push(o));
    const ex = Object.keys(E).map(Number).sort((a, b) => a - b).map(t => { const A = E[t], oc = A.filter(o => o.c).reduce((s, o) => s + o.oi, 0), op = A.reduce((s, o) => s + o.oi, 0) - oc; return { t, A, oi: oc + op, pc: oc ? +(op / oc).toFixed(3) : null }; });
    const big = ex.filter(e => e.t - now < 45 * 864e5).reduce((b, e) => !b || e.oi > b.oi ? e : b, null), near = ex[0], A30 = L.filter(o => o.exp - now < 30 * 864e5), W = oWalls(A30, spot);
    const oc = L.filter(o => o.c).reduce((s, o) => s + o.oi, 0);
    snap = { ...snap, oi: Math.round(tot), pc: oc ? +((tot - oc) / oc).toFixed(3) : null, src: Object.fromEntries(Object.entries(src).map(([k, v]) => [k, Math.round(v / tot * 100)])), cw: W.cw, pw: W.pw,
      big: big ? { t: big.t, mp: oMaxPain(big.A), oi: Math.round(big.oi), pc: big.pc, ...oWalls(big.A, spot) } : null, near: near ? { t: near.t, mp: oMaxPain(near.A), oi: Math.round(near.oi) } : null };
  }
  const k = 'osnap:' + cur, arr = (await KV.get(k, 'json')) || []; arr.push(snap); if (arr.length > 2200) arr.splice(0, arr.length - 2200); await KV.put(k, JSON.stringify(arr));
}
// Top-Trader-Verhältnis / Kaufdruck von OKX (offizielle, freie Daten) – Ersatz, wenn Binance nicht antwortet
const okxInst = code => String(code || '').replace(/USDT$/, '') + '-USDT-SWAP';
const okxLast = j => { if (!j || String(j.code) !== '0' || !Array.isArray(j.data) || !j.data.length) throw new Error('OKX ' + (j && j.msg || 'leer')); return j.data.reduce((a, r) => +r[0] > +a[0] ? r : a); };
async function okxTop(code, per) { const r = okxLast(await oJ(`https://www.okx.com/api/v5/rubik/stat/contracts/long-short-position-ratio-contract-top-trader?instId=${okxInst(code)}&period=${per}`)), v = +r[1]; if (!isFinite(v) || v <= 0) throw new Error('OKX-Wert ungültig'); return v; }
async function okxTaker(code, per) { const r = okxLast(await oJ(`https://www.okx.com/api/v5/rubik/stat/taker-volume-contract?instId=${okxInst(code)}&period=${per}&unit=1`)), sv = +r[1], bv = +r[2]; if (!(sv > 0) || !isFinite(bv)) throw new Error('OKX-Wert ungültig'); return bv / sv; }
const errShort = e => String(e && e.message || e).replace(/^Error: /, '').slice(0, 40);
// Schatten-Filter: hätte der Options- bzw. Top-Trader-Filter diesen Elliott-Trade verhindert? (wird nur notiert, blockiert nichts)
async function fltEval(env, sym, code, dir, px) {
  const out = {}; const cur = /^(BTC|ETH)\//.exec(sym || '');
  if (cur) { try { const arr = (await env.WDESK.get('osnap:' + cur[1], 'json')) || [], s = arr[arr.length - 1];
    if (s && Date.now() - s.t < 3 * 36e5 && s.cw != null && s.pw != null) { const blk = dir > 0 ? s.cw > px && (s.cw - px) / px < .015 : s.pw < px && (px - s.pw) / px < .015; out.o = blk ? 'block' : 'ok'; out.ow = dir > 0 ? s.cw : s.pw; } } catch (_) {} }
  { let r = null, src = 'B', be = null, oe = null;
    try { const j = await oJ(`https://fapi.binance.com/futures/data/topLongShortPositionRatio?symbol=${code}&period=1h&limit=1`); r = Array.isArray(j) && j.length ? +j[j.length - 1].longShortRatio : null; if (r == null || !isFinite(r)) { r = null; throw new Error('Binance leer'); } }
    catch (e) { be = /^HTTP/.test(errShort(e)) ? 'Binance ' + errShort(e) : errShort(e); try { r = await okxTop(code, '1H'); src = 'O'; elogPush('daten', `Top-Trader: Binance nicht erreichbar (${be}) – OKX als Ersatz`); } catch (e2) { oe = errShort(e2); r = null; } }
    if (r != null) { out.tr = +r.toFixed(3); out.trs = src; out.t = (dir > 0 ? r < .8 : r > 1.25) ? 'block' : 'ok'; }
    else { out.te = `${be || 'Binance ?'} · ${oe || 'OKX ?'}`; elogPush('daten', `Top-Trader für Schatten-Filter fehlt: ${out.te}`); } }
  // 📊 Futures-Ampel (Open Interest, Funding, Kaufdruck, Masse) – gleiche Regeln wie im Markt-Reiter
  try { const base = String(code || '').replace(/USDT$/, ''); if (base) { const E = makeEngine({ acct: { bal: 0 }, data: {}, notify: () => {} }), sc = E.mkScore(await E.mkData(u => oJ(u), base)); if (sc && sc.why.length >= 2) { const a = dir > 0 ? sc.L : sc.S; out.a = a === 'r' ? 'block' : 'ok'; out.as = sc.s; } } } catch (_) {}
  return Object.keys(out).length ? out : null;
}
// 🔔 Gefolgte Hyperliquid-Trader (★ in der App): alle 2 Min. prüfen, Änderungen als Mitteilung (Schalter „whale“ in der App)
async function whRun(env) {
  const KV = env.WDESK; if (!KV) return; const now = Date.now(), st = (await KV.get('whst', 'json')) || { t: 0, snap: {} };
  if (now - st.t < 115e3) return;
  let sm = null; try { const sn = await snapGet(env), raw = sn && sn.data && sn.data.wdesk_sm; sm = raw ? (typeof raw === 'string' ? JSON.parse(raw) : raw) : null; } catch (_) {}
  const W = ((sm && sm.watch) || []).filter(w => w && /^0x[0-9a-fA-F]{40}$/.test(w.a)).slice(0, 10);
  st.t = now;
  if (!W.length) { st.snap = {}; await KV.put('whst', JSON.stringify(st)); return; }
  const hl = async b => { const r = await fetch('https://api.hyperliquid.xyz/info', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b), signal: AbortSignal.timeout(8000) }); if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); };
  let mids = {}; try { mids = await hl({ type: 'allMids' }); } catch (_) {}
  const cpc = (await KV.get('cpcfg', 'json')) || {}, cpW = new Set(cpc.on ? (cpc.wallets || []).map(w => w.a) : []);
  const fmtP = v => v >= 1000 ? v.toLocaleString('de-DE', { maximumFractionDigits: 1 }) : v.toLocaleString('de-DE', { maximumSignificantDigits: 5 });
  const keep = {}, msgs = [], inb = [];
  for (const w of W) {
    let x = null; try { x = await hl({ type: 'clearinghouseState', user: w.a }); } catch (_) { if (st.snap[w.a]) keep[w.a] = st.snap[w.a]; continue; }
    const cur = {}; ((x && x.assetPositions) || []).map(q => q.position).filter(p => p && +p.szi !== 0).forEach(p => { cur[p.coin] = { dir: +p.szi > 0 ? 1 : -1, sz: Math.abs(+p.szi), lev: (p.leverage && +p.leverage.value) || null }; });
    keep[w.a] = cur; const old = st.snap[w.a]; if (!old) continue; // erster Blick: nur merken
    const nm = w.n || (w.a.slice(0, 6) + '…' + w.a.slice(-4)), copy = cpW.has(w.a);
    const ev = (coin, txt, big) => { const px = +mids[coin] || 0; inb.push({ id: (now + inb.length).toString(36) + 'wh', t: now, a: w.a, n: w.n || '', coin, txt, px: px || null }); if (copy && big) return; msgs.push({ title: `🐋 ${nm}: ${coin} ${txt}`, body: (px ? 'Kurs ' + fmtP(px) + ' · ' : '') + 'Gefolgter Trader (Hyperliquid)', sym: '' }); };
    Object.keys(cur).forEach(c => { const n = cur[c], o = old[c];
      if (!o) ev(c, `${n.dir > 0 ? 'Long' : 'Short'} eröffnet${n.lev ? ` (${n.lev}×)` : ''}`, true);
      else if (o.dir !== n.dir) ev(c, `gedreht → ${n.dir > 0 ? 'Long' : 'Short'}`, true);
      else if (n.sz > o.sz * 1.25) ev(c, `${n.dir > 0 ? 'Long' : 'Short'} aufgestockt`, false);
      else if (n.sz < o.sz * .75) ev(c, 'teilweise geschlossen', false); });
    Object.keys(old).forEach(c => { if (!cur[c]) ev(c, `${old[c].dir > 0 ? 'Long' : 'Short'} geschlossen`, true); });
  }
  st.snap = keep; await KV.put('whst', JSON.stringify(st));
  if (inb.length) { const L = (await KV.get('whinb', 'json')) || []; L.unshift(...inb.reverse()); if (L.length > 60) L.length = 60; await KV.put('whinb', JSON.stringify(L)); }
  for (const m of msgs.slice(0, 8)) { try { await pushAll(env, { kind: 'whale', ...m }); } catch (_) {} }
  if (msgs.length > 8) { try { await pushAll(env, { kind: 'whale', title: `🐋 ${msgs.length - 8} weitere Änderungen`, body: 'Details im Smart-Reiter', sym: '' }); } catch (_) {} }
}
// 📈 Trendfolger (nur Bybit Demo): 4h-Ausbruch über das Hoch der letzten 240 Kerzen (40 Tage) → Long zur nächsten Kerze,
// Stop 3 × ATR(14) fest bei Bybit, Ausstieg wenn eine 4h-Kerze unter dem Tief der letzten 120 Kerzen (20 Tage) schließt.
// Zyklus-Pause 18–36 Monate nach dem Bitcoin-Halving (per Schalter überstimmbar). Volumen- und Profi-Filter nur auf Wunsch.
// Was nicht gehandelt wird, läuft als Schatten-Trade mit denselben Regeln mit (zum Vergleich).
const TF_SYMS = ['AAVE', 'ADA', 'ALGO', 'APT', 'ARB', 'ATOM', 'AVAX', 'AXS', 'BCH', 'BNB', 'BTC', 'CRV', 'DOGE', 'DOT', 'ETC', 'ETH', 'FIL', 'GRT', 'HBAR', 'ICP', 'IMX', 'INJ', 'LDO', 'LINK', 'LTC', 'MANA', 'NEAR', 'OP', 'SAND', 'SOL', 'STX', 'SUI', 'THETA', 'TRX', 'UNI', 'VET', 'XLM', 'XRP', 'ZEC'];
const TF_H = 4 * 36e5, TF_N = 240, TF_X = 120, TF_K = 3, TF_LEV = 5;
const TF_HALV = [Date.UTC(2020, 4, 11), Date.UTC(2024, 3, 20)]; // nächstes Halving (ca. 2028) hier nachtragen
const tfCyc = now => { const h = Math.max(...TF_HALV.filter(x => x <= now)); return (now - h) / (30.4 * 864e5); };
const tfInPause = m => m >= 18 && m < 36;
function tfCfg(c) { c = c || {}; const r = +c.risk; return { on: !!c.on, risk: Math.min(500, Math.max(5, isFinite(r) && r > 0 ? Math.round(r) : 50)), cycOff: !!c.cycOff, vol: !!c.vol, pro: !!c.pro, max: Math.min(6, Math.max(1, Math.round(+c.max || 4))), t: c.t || 0 }; }
// Kennzahlen der letzten fertigen Kerze (bars aufsteigend, nur fertige Kerzen)
function tfCalc(bars) {
  const n = bars.length; if (n < TF_N + 2) return null;
  let a = bars[0].h - bars[0].l; for (let i = 1; i < n; i++) { const b = bars[i], pc = bars[i - 1].c, tr = Math.max(b.h - b.l, Math.abs(b.h - pc), Math.abs(b.l - pc)); a = (a * 13 + tr) / 14; }
  const L = bars[n - 1]; let hi = -Infinity, lo = Infinity, vs = 0;
  for (let i = n - 1 - TF_N; i < n - 1; i++) hi = Math.max(hi, bars[i].h);
  for (let i = n - 1 - TF_X; i < n - 1; i++) lo = Math.min(lo, bars[i].l);
  for (let i = n - 51; i < n - 1; i++) vs += bars[i].v;
  return { t: L.t, c: L.c, h: L.h, l: L.l, v: L.v, atr: a, hi, lo, v50: vs / 50, brk: L.c > hi, out: L.c < lo };
}
async function tfBars(sym, now) {
  const r = await kFetch(`https://api.bybit.com/v5/market/kline?category=linear&symbol=${sym}USDT&interval=240&limit=300`); if (!r.ok) throw new Error('HTTP ' + r.status);
  const j = await r.json(), l = j && j.result && j.result.list; if (!Array.isArray(l) || !l.length) throw new Error('keine Kerzen');
  return l.map(k => ({ t: +k[0], o: +k[1], h: +k[2], l: +k[3], c: +k[4], v: +k[5] })).filter(b => isFinite(b.c) && b.t + TF_H <= now).sort((x, y) => x.t - y.t);
}
// Profi-Filter (Binance Futures): Top-Trader nicht schon stark Long (< 1,9) und Käufer nicht schwach (> 0,8). Nicht erreichbar → zählt als bestanden (steht im Protokoll).
async function tfPro(sym) {
  try { return await tfProB(sym); } catch (e) { // Binance weg → OKX (gleiche Kennzahlen, 5 Min.)
    let ls, bs; try { [ls, bs] = await Promise.all([okxTop(sym + 'USDT', '5m'), okxTaker(sym + 'USDT', '5m')]); } catch (e2) { throw new Error(`${errShort(e)}; OKX: ${errShort(e2)}`); }
    return { ok: ls < 1.9 && bs > 0.8, ls, bs, src: 'OKX' }; }
}
async function tfProB(sym) {
  const B = 'https://fapi.binance.com/futures/data/', q = `?symbol=${sym}USDT&period=5m&limit=1`;
  const g = async u => { const r = await fetch(B + u + q, { signal: AbortSignal.timeout(6000) }); if (!r.ok) throw new Error('Binance HTTP ' + r.status); const j = await r.json(); if (!Array.isArray(j) || !j.length) throw new Error('Binance leer'); return j[0]; };
  const [tp, tk] = await Promise.all([g('topLongShortPositionRatio'), g('takerlongshortRatio')]);
  const ls = +tp.longShortRatio, bs = +tk.buySellRatio; if (!isFinite(ls) || !isFinite(bs)) throw new Error('Binance-Daten unvollständig');
  return { ok: ls < 1.9 && bs > 0.8, ls, bs };
}
const tfDt = t => new Date(t).toLocaleString('de-DE', { timeZone: 'Europe/Berlin', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
async function tfRun(env, bx, cfg, tfc, equity, now, ev, log, bpos, dlb, calp, opt = {}) {
  const s = bx.bots.tf || (bx.bots.tf = {}), setL = t => { if (s.last !== t) s.last = t; };
  const cand = Math.floor(now / TF_H) * TF_H - TF_H, m = tfCyc(now), pause = tfInPause(m) && !tfc.cycOff;
  s.cyc = +m.toFixed(1); s.pause = tfInPause(m);
  const mine = () => bx.pos.filter(p => p.strat === 'tf' && !p.close && !p.closing);
  const block = () => cfg.lock ? 'Tagesverlust-Grenze' : dlb ? 'Bot-Tageslimit' : null;
  // a) zurückgestellte Einstiege (Termin-Pause) nachholen – nur bis Ende der nächsten Kerze
  s.pend = (s.pend || []).filter(q => now < q.exp);
  if (s.pend.length && !calp && !block()) { for (const q of [...s.pend]) { s.pend = s.pend.filter(x => x !== q); await tfOpen(env, bx, s, tfc, q, now, ev, log, bpos, 'nach Termin-Pause'); } }
  // a2) Münzen, deren Kerze Bybit zu spät geliefert hat: 15 Min. lang jede Minute nachholen
  if (s.done === cand && s.lag && s.lag.cand === cand && s.lag.syms.length) {
    const D2 = {}, miss = [];
    await Promise.all(s.lag.syms.map(async y => { try { const b = opt.bars ? opt.bars(y) : await tfBars(y, now); const c = b && tfCalc(b); if (c && c.t === cand) D2[y] = c; else miss.push(y); } catch (e) { miss.push(y); } }));
    s.lag.syms = miss.sort();
    if (Object.keys(D2).length) await tfProc(D2, ' (nachgeholt)');
    if (!miss.length || now - (cand + TF_H) > 15 * 60e3) { const bs = miss.join(', '); if (bs && bs !== s.bad) log(`Trendfolger: keine aktuelle 4h-Kerze für ${bs} – auch nach 15 Min. nicht, wird übersprungen (Meldung nur bei Änderung)`); s.bad = bs || undefined; s.lag = null; }
    return;
  }
  if (s.done === cand) return; // diese 4h-Kerze ist schon verarbeitet
  if (now - (cand + TF_H) < 60e3 && !opt.force) return; // Bybit 1 Min. Zeit geben, die Kerze abzuschließen
  // b) Kerzen aller Münzen holen (je 8 gleichzeitig)
  const D = {}, bad = [];
  for (let i = 0; i < TF_SYMS.length; i += 8) {
    await Promise.all(TF_SYMS.slice(i, i + 8).map(async y => { try { const b = opt.bars ? opt.bars(y) : await tfBars(y, now); const c = b && tfCalc(b); if (c && c.t === cand) D[y] = c; else bad.push(y); } catch (e) { bad.push(y); } }));
  }
  // Aussetzer (Bybit bremst kurz) einzeln noch einmal versuchen – sonst würde ein Ausbruch verpasst
  // Höchstens 4 gleichzeitig, nur ein zweiter Versuch; was dann fehlt, holt a2) ab der nächsten Minute nach
  if (bad.length && bad.length <= 12) { const again = bad.splice(0); await new Promise(r => setTimeout(r, opt.bars ? 0 : 1000));
    await bxPool(again, 4, async y => { try { const b = opt.bars ? opt.bars(y) : await tfBars(y, now); const c = b && tfCalc(b); if (c && c.t === cand) D[y] = c; else bad.push(y); } catch (e) { bad.push(y); } }); }
  if (Object.keys(D).length < TF_SYMS.length / 2) { setL(`⚠️ Kerzen ${tfDt(cand + TF_H)}: nur ${Object.keys(D).length} von ${TF_SYMS.length} Münzen geladen – nächste Minute neu`); if (now - (cand + TF_H) > 3 * 36e5) s.done = cand; return; }
  s.done = cand; if (bad.length) s.lag = { cand, syms: bad.sort() }; else { s.lag = null; s.bad = undefined; }
  const sig = await tfProc(D, '');
  async function tfProc(D, late) {
  // c) Ausstieg laufender Positionen: Schluss unter 20-Tage-Tief → schließen (Stop liegt ohnehin bei Bybit)
  for (const p of mine()) { const y = p.sym.split('/')[0], d = D[y]; if (d && d.out) { p.close = 'Ausstieg: Schluss unter 20-Tage-Tief'; ev.push({ title: `📈 Trendfolger: ${y} Ausstieg`, body: `4h-Schluss ${deNum(d.c)} unter 20-Tage-Tief ${deNum(d.lo)} – Position wird geschlossen`, sym: p.sym }); } }
  // d) Schatten-Trades mit denselben Regeln weiterführen
  const sh = s.sh || [], shh = s.shh || [];
  for (const q of [...sh]) { const d = D[q.sym]; if (!d || d.t <= q.t) continue; let R = null, why = '';
    if (d.l <= q.sl) { R = (Math.min(q.sl, d.h) - q.e) / (q.e - q.sl); why = 'Stop'; } else if (d.out) { R = (d.c - q.e) / (q.e - q.sl); why = 'Ausstieg'; }
    if (R != null) { sh.splice(sh.indexOf(q), 1); shh.unshift({ sym: q.sym, e: q.e, x: why === 'Stop' ? q.sl : d.c, R: +(R - 0.0021 * q.e / (q.e - q.sl)).toFixed(2), t0: q.t, t1: d.t + TF_H, why: q.why, ex: why }); } }
  // e) neue Ausbrüche (alphabetisch, wie im Labor)
  const sig = [];
  for (const y of Object.keys(D).sort()) { const d = D[y]; if (!d.brk) continue;
    if (tfc.vol && !(d.v >= 2 * d.v50)) { sig.push({ y, d, why: 'Volumen unter 2×' }); continue; }
    let pr = null; if (tfc.pro) { try { pr = await tfPro(y); } catch (e) { log(`Trendfolger: Profi-Daten ${y} nicht erreichbar (${e.message}) – Filter übersprungen`); } if (pr && !pr.ok) { sig.push({ y, d, why: `Profi-Filter (Top-Trader ${pr.ls.toFixed(2)}, Käufer ${pr.bs.toFixed(2)})` }); continue; } }
    if (pause) { sig.push({ y, d, why: `Zyklus-Pause (Monat ${Math.floor(m)} nach Halving)` }); continue; }
    if (bx.pos.some(p => p.code === y + 'USDT' && !p.close && p.mode !== 'spot') || bpos[y + 'USDT']) { sig.push({ y, d, why: 'schon eine Position auf ' + y }); continue; }
    sig.push({ y, d, go: true }); }
  const S = s.sig || [];
  for (const g of sig) {
    const q = { sym: g.y, atr: g.d.atr, c: g.d.c, sigT: g.d.t, exp: cand + 2 * TF_H };
    let why = g.why;
    if (g.go) { const b = block(); if (b) why = b; else if (mine().length >= tfc.max) why = `schon ${tfc.max} Positionen`; else if (calp) { s.pend = [...(s.pend || []), q]; why = `zurückgestellt: Termin-Pause bis ${calHM(calp.u)}`; } else { const r = await tfOpen(env, bx, s, tfc, q, now, ev, log, bpos, late ? 'Kerze nachgeholt' : ''); if (r !== true) why = r; } }
    S.unshift({ t: g.d.t + TF_H, sym: g.y, px: g.d.c, ok: !why, why: (why || 'eröffnet') + late });
    if (why && !/zurückgestellt|schon eine Position/.test(why) && sh.length < 40 && !sh.some(z => z.sym === g.y)) sh.push({ sym: g.y, e: g.d.c, sl: g.d.c - TF_K * g.d.atr, t: g.d.t, why });
  }
  s.sig = S.slice(0, 40); s.sh = sh; s.shh = shh.slice(0, 60);
  return sig;
  }
  // f) Verlauf inkl. offener Positionen (für den Rückgang), einmal je 4h-Kerze
  const booked = (s.pnl || 0), open = mine().reduce((a, p) => { const x = bpos[p.code]; return a + (x ? bxNum(x.unrealisedPnl, 0) : 0); }, 0), eq = booked + open;
  s.peak = Math.max(s.peak || 0, eq); s.dd = Math.min(s.dd || 0, eq - s.peak); s.eq = +eq.toFixed(2);
  s.eqh = [...(s.eqh || []), [cand + TF_H, +eq.toFixed(2)]].slice(-540);
  setL(`${pause ? `⏸ Zyklus-Pause (Monat ${Math.floor(m)} nach Halving) – Schatten-Trades laufen` : `aktiv · Monat ${Math.floor(m)} nach Halving`} · ${mine().length}/${tfc.max} Positionen · geprüft ${tfDt(cand + TF_H)}${sig.length ? ' · ' + sig.length + (sig.length > 1 ? ' Ausbrüche' : ' Ausbruch') : ''}`);
}
async function tfOpen(env, bx, s, tfc, q, now, ev, log, bpos, note) {
  const code = q.sym + 'USDT';
  if (bx.pos.some(p => p.code === code && !p.close && p.mode !== 'spot') || bpos[code]) return 'schon eine Position auf ' + q.sym;
  if (bx.pos.filter(p => !p.close && !p.gone && p.mode !== 'spot').length >= BX_POS_MAX) return `max. ${BX_POS_MAX} Bybit-Positionen`;
  if (!(await kvOK(env, {}))) return 'Server-Speicher voll oder gestört';
  let px = q.c; try { const k = await klines(code, '1m', 2, 'bybit'); if (!k.err) px = k.bars[k.bars.length - 1].c; } catch (_) {}
  const dist = TF_K * q.atr; if (!(dist > 0 && dist < px * 0.5)) return 'Stop-Abstand ungültig';
  const sl = px - dist, qty = tfc.risk / dist;
  const np = { id: Math.max(Date.now(), ...bx.pos.map(p => +p.id || 0)) + 1, key: 'binance:' + q.sym + '/USDT', sym: q.sym + '/USDT', label: q.sym + '/USDT 📈Trendfolger', mode: 'fut', lev: TF_LEV, dir: 1, entry: px, qty, qty0: qty, sl, sl0: sl, tps: [], be: false, trail: 0, t0: now, risk$: tfc.risk, bot: 'tf', btf: '4h', strat: 'tf' };
  try { const errs = await bxOpen(env, np, code, now); bx.pos.push(np); errs.forEach(e => log(`${np.label}: ${e}`));
    ev.push({ title: `🟠 Bybit Demo: ${np.label} Long eröffnet`, body: `Ausbruch über 40-Tage-Hoch${note ? ' (' + note + ')' : ''} · @ ${deNum(np.entry)} · Stop ${deNum(np.sl)} (3 ATR) · Risiko $${tfc.risk}`, sym: np.sym }); return true; }
  catch (e) { log(`${np.label}: Order fehlgeschlagen – ${e.message}`); return 'Order fehlgeschlagen: ' + e.message; }
}
// 🧲 Max-Pain-Bot (nur Bybit Demo): in den letzten 3 Tagen vor dem größten Verfall Richtung Max Pain, Ausstieg spätestens 15 Min. vor Verfall
// 🐋 Wallet-Kopie auf Bybit Demo: gefolgte Hyperliquid-Wallets prüfen (jede Minute, auch bei geschlossener App) – eröffnen, drehen, schließen nachmachen
// Risiko je Kopie in $: nie eingestellt → 100 $ (wie die Bots), null → % vom Konto
const cpUsd = c => c && c.usd === undefined ? 100 : c && +c.usd > 0 ? +c.usd : null;
async function cpRun(env, bx, cpc, equity, now, ev, log, bpos, dlb, calp) {
  const kvc = {};
  const KV = env.WDESK, snap = (await KV.get('cpsnap', 'json')) || {}, snap0 = JSON.stringify(snap), s = bx.bots.cp || (bx.bots.cp = {}), slp = Math.min(10, Math.max(1, +cpc.slp || 3)) / 100, risk = Math.min(2, Math.max(.1, +cpc.risk || .5));
  let errN = 0; const msgs = [];
  // Hyperliquid bremst geteilte Server-Adressen manchmal (HTTP 429) → kurz warten und erneut versuchen; verpasste Änderungen holt der nächste erfolgreiche Abruf nach.
  // Alle Wallets gleichzeitig abfragen (je Abruf höchstens 2,5 s), danach der Reihe nach auswerten wie bisher.
  const WL = (cpc.wallets || []).slice(0, 10), WR = await Promise.all(WL.map(async w => { let st = null, em = '';
    try { const r = await fetch('https://api.hyperliquid.xyz/info', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type: 'clearinghouseState', user: w.a }), signal: AbortSignal.timeout(2500) }); if (!r.ok) throw new Error('HTTP ' + r.status); st = await r.json(); } catch (e) { em = e.name === 'TimeoutError' ? 'keine Antwort (2,5 s)' : e.message; } // kein Wiederholen hier – der nächste Durchgang (1 Min.) holt es nach
    return { st, em }; }));
  for (const [wi, w] of WL.entries()) {
    let { st, em } = WR[wi];
    const hs = s.hl || (s.hl = {}), hw = hs[w.a] || (hs[w.a] = { ok: 0, err: 0, f: 0, h: Math.floor(now / 36e5) });
    if (hw.h !== Math.floor(now / 36e5)) { hw.pok = hw.ok; hw.perr = hw.err; hw.ok = 0; hw.err = 0; hw.h = Math.floor(now / 36e5); }
    if (!st) { errN++; hw.err++; hw.f = (hw.f || 0) + 1; if (hw.f === 15) { msgs.push(`${w.n || w.a.slice(0, 8)}: Hyperliquid seit 15 Min. nicht erreichbar (${em}) – Kopien verzögern sich`); elogPush('daten', `Hyperliquid seit 15 Min. nicht erreichbar (${em}) – Wallet ${w.n || w.a.slice(0, 8)}`, true); } continue; }
    hw.ok++; if (hw.f >= 15) msgs.push(`${w.n || w.a.slice(0, 8)}: Hyperliquid wieder erreichbar`); hw.f = 0;
    const cur = {}; ((st && st.assetPositions) || []).map(x => x.position).filter(p => p && +p.szi !== 0).forEach(p => { cur[p.coin] = { dir: +p.szi > 0 ? 1 : -1, sz: Math.abs(+p.szi) }; });
    const old = snap[w.a], nm = w.n || (w.a.slice(0, 6) + '…' + w.a.slice(-4)); snap[w.a] = cur;
    if (!old) { msgs.push(`${nm}: beobachtet (${Object.keys(cur).length} offen – bestehende werden nicht kopiert)`); continue; }
    const mine = coin => bx.pos.filter(p => p.strat === 'cp' && p.cpA === w.a && p.cpCoin === coin && !p.close);
    // geschlossen oder gedreht → eigene Kopie schließen
    for (const coin of Object.keys(old)) {
      const n = cur[coin]; if (n && n.dir === old[coin].dir) continue;
      const had = mine(coin); for (const p of had) { p.close = n ? 'Wallet hat gedreht' : 'Wallet hat geschlossen'; msgs.push(`${nm}: ${coin} ${n ? 'gedreht' : 'geschlossen'} – Kopie wird geschlossen`); }
      if (n && had.length) delete snap[w.a][coin]; // erst schließen, im nächsten Lauf in die neue Richtung eröffnen
    }
    // neu eröffnet → kopieren
    for (const coin of Object.keys(cur)) {
      if (old[coin] && old[coin].dir === cur[coin].dir) continue; if (!snap[w.a][coin]) continue;
      if (dlb) { msgs.push(`${nm}: ${coin} nicht kopiert – Tagesverlust-Grenze erreicht`); continue; }
      if (calp) { msgs.push(`${nm}: ${coin} nicht kopiert – Termin-Pause bis ${calHM(calp.u)} (${calp.n})`); continue; }
      if (!/^[A-Z0-9]{2,12}$/.test(coin)) { msgs.push(`${nm}: ${coin} gibt es nicht auf Bybit`); continue; }
      const code = coin + 'USDT', n = cur[coin];
      if (bpos[code] || bx.pos.some(p => p.code === code && p.mode !== 'spot' && !p.close)) { msgs.push(`${nm}: ${coin} übersprungen – schon eine Position auf ${code}`); continue; }
      if (bx.pos.filter(p => !p.close && !p.gone && p.mode !== 'spot').length >= BX_POS_MAX) { msgs.push(`${nm}: ${coin} übersprungen – max. ${BX_POS_MAX} Bybit-Positionen`); continue; }
      if (!(await kvOK(env, kvc))) { msgs.push(`${nm}: ${coin} nicht kopiert – Server-Speicher voll oder gestört`); continue; }
      let px = 0; try { const k = await klines(code, '1m', 2, 'bybit'); if (!k.err) px = k.bars[k.bars.length - 1].c; } catch (_) {}
      if (!(px > 0)) { msgs.push(`${nm}: ${coin} gibt es nicht auf Bybit`); continue; }
      const sl = px * (1 - n.dir * slp), r$ = cpUsd(cpc) || equity * risk / 100, qty = r$ / (px * slp), lev = Math.max(1, Math.min(BX_LEV_MAX, Math.floor(.9 / (slp + .006))));
      const np = { id: Math.max(Date.now(), ...bx.pos.map(p => +p.id || 0)) + 1, key: 'binance:' + coin + '/USDT', sym: coin + '/USDT', label: coin + '/USDT 🐋' + nm, mode: 'fut', lev, dir: n.dir, entry: px, qty, qty0: qty, sl, sl0: sl, tps: [], be: false, trail: 0, t0: now, risk$: r$, bot: 'cp', btf: 'Kopie', strat: 'cp', cpA: w.a, cpCoin: coin };
      try { const errs = await bxOpen(env, np, code, now); bx.pos.push(np); msgs.push(`${nm}: ${coin} ${n.dir > 0 ? 'Long' : 'Short'} kopiert @ ${deNum(np.entry)}`);
        ev.push({ title: `🐋 Bybit Demo: ${coin} ${n.dir > 0 ? 'Long' : 'Short'} kopiert`, body: `von ${nm} · @ ${deNum(np.entry)} · ${np.qty0b} Stk. · Stop ${deNum(np.sl)} (${Math.round(slp * 100)} %)`, sym: coin + '/USDT' }); errs.forEach(m => log(`${np.label}: ${m}`)); }
      catch (e) { msgs.push(`${nm}: ${coin} Order fehlgeschlagen – ${e.message}`); log(`Wallet-Kopie ${np.label}: Order fehlgeschlagen – ${e.message}`); }
    }
  }
  for (const a of Object.keys(snap)) if (!(cpc.wallets || []).some(w => w.a === a)) delete snap[a];
  if (JSON.stringify(snap) !== snap0) await KV.put('cpsnap', JSON.stringify(snap)); // nur bei Änderung speichern (KV-Schreiblimit)
  for (const a of Object.keys(s.hl || {})) if (!(cpc.wallets || []).some(w => w.a === a)) delete s.hl[a];
  const H = Object.values(s.hl || {}), ok = H.reduce((a, x) => a + (x.pok != null ? x.pok : x.ok), 0), er = H.reduce((a, x) => a + (x.perr != null ? x.perr : x.err), 0);
  s.hq = ok + er ? Math.round(ok / (ok + er) * 100) : null; // Anteil erfolgreicher Abrufe (letzte volle Stunde)
  const t = msgs.length ? msgs.slice(-4).join(' · ') : `läuft · ${(cpc.wallets || []).length} Wallets · ${bx.pos.filter(p => p.strat === 'cp' && !p.close).length} Kopien offen`;
  if ((msgs.length || !s.last || /^läuft|nicht erreichbar \(HTTP/.test(s.last)) && s.last !== t) { s.last = t; s.t = now; }
}
async function mpRun(env, bx, cfg, mpc, equity, now, ev, log, bpos) {
  for (const cur of ['BTC', 'ETH']) {
    const c = mpc[cur]; if (!c || !c.on) continue; const id = 'mp-' + cur, s = bx.bots[id] || (bx.bots[id] = {}), setL = t => { if (s.last !== t) s.last = t; };
    if (bx.pos.some(p => p.strat === 'mp' && p.mpCur === cur)) { setL('Position läuft'); continue; }
    const arr = (await env.WDESK.get('osnap:' + cur, 'json')) || [], sn0 = arr.filter(x => x.big).pop();
    if (!sn0 || now - sn0.t > 6 * 36e5) { setL('wartet auf Options-Daten (Schnappschuss stündlich)'); continue; }
    const E0 = sn0.big, w0 = E0.t - 72 * 36e5, w1 = E0.t - 2 * 36e5, dt = x => new Date(x).toLocaleString('de-DE', { timeZone: 'Europe/Berlin', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
    if (now < w0) { setL(`wartet auf Fenster: größter Verfall ${dt(E0.t)} · handelt ab ${dt(w0)}`);
      if (now >= w0 - 24 * 36e5 && s.remind !== E0.t) { s.remind = E0.t; ev.push({ title: `🧲 Max-Pain-Fenster ${cur} beginnt morgen`, body: `Verfall ${dt(E0.t)} · ab ${dt(w0)} handelt der Bot. Bitte in den nächsten Tagen ab und zu den Optionen-Reiter öffnen – der Server bekommt Deribit nur über die App.`, sym: cur + '/USDT' }); }
      continue; }
    if (now >= w1) { setL(`Fenster vorbei (Verfall ${dt(E0.t)})`); continue; }
    if (s.mpE === E0.t) { setL(`schon gehandelt für Verfall ${dt(E0.t)}`); continue; }
    // nur mit Deribit-Daten (größter Options-Markt) – sonst ist Max Pain ungenau
    const sn = arr.filter(x => x.big && x.src && x.src.Deribit > 0 && now - x.t < 3 * 36e5 && !(x.old && x.old.Deribit && now - x.old.Deribit > 3 * 36e5) && x.big.t === E0.t).pop();
    if (!sn) { setL('im Fenster · Deribit-Daten fehlen (Server gesperrt) – bitte die App öffnen (Optionen-Reiter)'); continue; }
    const E = sn.big;
    const code = cur + 'USDT'; let px = 0; try { const k = await klines(code, '1m', 2, 'bybit'); if (!k.err) px = k.bars[k.bars.length - 1].c; } catch (_) {}
    if (!(px > 0) || !(E.mp > 0)) continue;
    const sd = px * ((sn.dvol || 50) / 100) * Math.sqrt(1 / 365), gap = E.mp - px, d = Math.sign(gap), need = Math.max(.015 * px, .75 * sd);
    const reach = 1.5 * px * ((sn.dvol || 50) / 100) * Math.sqrt(Math.max(.1, (E.t - now) / 864e5) / 365); // 1,5× erwartete Bewegung bis zum Verfall
    if (Math.abs(gap) > reach) { setL(`im Fenster · Max Pain ${deNum(E.mp)} zu weit weg (${(Math.abs(gap) / px * 100).toFixed(1).replace('.', ',')} % – erreichbar bis ca. ${(reach / px * 100).toFixed(1).replace('.', ',')} %) – kein Trade`); continue; }
    if (Math.abs(gap) < need) { setL(`im Fenster · Kurs ${(Math.abs(gap) / px * 100).toFixed(1).replace('.', ',')} % von Max Pain ${deNum(E.mp)} – zu nah (mind. ${(need / px * 100).toFixed(1).replace('.', ',')} %)`); continue; }
    let sl = d < 0 ? (E.cw > px && E.cw - px < 1.5 * sd ? E.cw * 1.002 : px + sd) : (E.pw < px && px - E.pw < 1.5 * sd ? E.pw * .998 : px - sd);
    if (Math.abs(px - sl) < .4 * sd) sl = px - d * .4 * sd;
    const risk = Math.abs(px - sl); if (Math.abs(gap) < risk) { setL(`im Fenster · Max Pain ${deNum(E.mp)} näher als der Stop – kein Trade`); continue; }
    const r$ = equity * (+c.risk || .5) / 100, qty = r$ / risk, lev = Math.max(1, Math.min(+c.lev || 5, Math.floor(.9 / (risk / px + .006))));
    const np = { id: Math.max(Date.now(), ...bx.pos.map(p => +p.id || 0)) + 1, key: 'binance:' + cur + '/USDT', sym: cur + '/USDT', label: cur + '/USDT 🧲Max-Pain', mode: 'fut', lev, dir: d, entry: px, qty, qty0: qty, sl, sl0: sl, tps: [{ p: px + d * Math.abs(gap) / 2, pct: 50, hit: false }, { p: E.mp, pct: 50, hit: false }], be: true, trail: 0, t0: now, risk$: r$, bot: id, btf: 'Verfall', strat: 'mp', mpCur: cur, texp: E.t };
    if (bpos[code] || bx.pos.some(p => p.code === code && p.mode !== 'spot' && !p.close)) { setL('übersprungen: schon eine Position auf ' + code); continue; }
    if (bx.pos.filter(p => !p.close && !p.gone && p.mode !== 'spot').length >= BX_POS_MAX) { setL(`übersprungen (max. ${BX_POS_MAX} Bybit-Positionen)`); continue; }
    if (!(await kvOK(env, {}))) { setL('Server-Speicher voll oder gestört – kein neuer Trade'); continue; }
    try { const errs = await bxOpen(env, np, code, now); bx.pos.push(np); s.mpE = E.t; setL(`${d > 0 ? 'Long' : 'Short'} eröffnet @ ${deNum(np.entry)} Richtung Max Pain ${deNum(E.mp)}`);
      ev.push({ title: `🟠 Bybit Demo: ${np.label} ${d > 0 ? 'Long' : 'Short'} eröffnet`, body: `@ ${deNum(np.entry)} · Ziel Max Pain ${deNum(E.mp)} · Stop ${deNum(np.sl)} · Ausstieg spätestens ${dt(E.t - 15 * 60e3)}`, sym: cur + '/USDT' }); errs.forEach(m => log(`${np.label}: ${m}`)); }
    catch (e) { s.mpE = E.t; setL('Order fehlgeschlagen: ' + e.message); log(`${np.label}: ${e.message}`); }
  }
}
// ================= 🧠 Claude-Analyse =================
// Die App schickt Kerzen, ihre Auto-Analyse und auf Wunsch ein Chart-Bild; der Server fragt Claude.
// Der Anthropic-Schlüssel liegt nur hier (Secret ANTHROPIC_API_KEY). Claude handelt nie selbst.
const AI_MODELS = { fast: 'claude-haiku-5-5', std: 'claude-sonnet-5-5', deep: 'claude-opus-5-5' };
const AI_SYS = `Du bist ein erfahrener Chartanalyst für Krypto- und TradFi-Perpetuals. Deine Werkzeuge: Elliott-Wellen, Fibonacci und das SK-System (Korrektur-Setup aus den Punkten 0–A–B: Einstieg in der Zone um 0,618 der Bewegung 0–A, Stop hinter 0, Ziele 1,0 / 1,272 / 1,6 der Bewegung 0–A ab B).
Du bekommst die letzten Kerzen, die automatische Analyse der App (beste Zählung, Alternative, SK-Setup, Ungültig-Marken, Trend der höheren Zeiteinheit, RSI), Funding/Open Interest und offene Positionen – manchmal auch ein Bild des Charts mit den Zeichnungen des Nutzers.
Bilde dir ein eigenes Urteil; die Auto-Analyse ist ein Hinweis, kein Befehl. Sei ehrlich über Unsicherheit. Wenn kein sauberes Setup da ist, sag „Abwarten“ und warum. Keine Gewinnversprechen.
Antworte auf Deutsch und ausschließlich über das Werkzeug „analyse“ (Zahlen als Zahlen, ohne Tausenderpunkte). Höchstens 3 Szenarien; Stop und Ziele müssen zur Richtung passen. Fasse dich knapp: je Feld wenige Sätze. Bei einer Nachfrage des Nutzers beantworte sie im Feld „kurz“ ausführlicher und passe den Rest an.`;
const AI_TOOL = { name: 'analyse', description: 'Strukturierte Chartanalyse für die App', input_schema: { type: 'object', properties: {
  kurz: { type: 'string', description: '2–3 Sätze Gesamteinschätzung (bei einer Nachfrage: die Antwort darauf)' },
  welle: { type: 'string', description: 'welche Welle wahrscheinlich läuft und warum' },
  alternative: { type: 'string', description: 'wichtigste Alternativzählung und woran man sie erkennt' },
  szenarien: { type: 'array', maxItems: 3, items: { type: 'object', properties: {
    name: { type: 'string' }, richtung: { type: 'string', enum: ['long', 'short', 'abwarten'] }, wahrscheinlichkeit: { type: 'number' },
    einstieg: { type: ['number', 'null'] }, stop: { type: ['number', 'null'] }, ziele: { type: 'array', items: { type: 'number' } }, ungueltig: { type: ['number', 'null'] },
    begruendung: { type: 'string', description: '1–3 Sätze' } }, required: ['name', 'richtung', 'begruendung'] } },
  risiken: { type: 'array', items: { type: 'string' } },
  fazit: { type: 'string', description: 'ein Satz: was würdest du jetzt tun' } }, required: ['kurz', 'welle', 'szenarien', 'fazit'] } };
// Notfall: Antwort kam als Text (evtl. abgeschnitten) – so viel wie möglich herauslesen
function aiParseText(t) {
  const x = String(t || '').replace(/```(?:json)?/gi, '').trim();
  try { const a = x.indexOf('{'), b = x.lastIndexOf('}'); if (a >= 0 && b > a) { const o = JSON.parse(x.slice(a, b + 1)); if (o && (o.kurz || o.szenarien)) return o; } } catch (_) {}
  const f = k => { const m = x.match(new RegExp('"' + k + '"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)')); try { return m ? JSON.parse('"' + m[1] + '"') : null; } catch (_) { return m ? m[1] : null; } };
  const o = { kurz: f('kurz'), welle: f('welle'), alternative: f('alternative'), fazit: f('fazit'), szenarien: [], risiken: [] };
  if (o.kurz || o.welle) return o;
  return { kurz: x.startsWith('{') ? '' : x.slice(0, 4000), szenarien: [], risiken: [] };
}
const aiDay = () => new Date().toISOString().slice(0, 10);
async function aiLoad(KV) { const a = (await KV.get('ai', 'json')) || {}; if (a.day !== aiDay()) { a.day = aiDay(); a.n = 0; } a.limit = a.limit || 20; a.hist = a.hist || []; return a; }
// 🧠 Claude automatisch: kurze Einschätzung nach einem Signal (Schalter + eigenes Tageslimit, je Paar/Zeiteinheit höchstens 1× pro Stunde)
async function aiAuto(env, ev) {
  const KV = env.WDESK; if (!KV || !env.ANTHROPIC_API_KEY || !ev || !ev.sym || !ev.code) return null;
  const a = await aiLoad(KV), au = a.auto || {}; if (!au.on) return null;
  if (au.day !== aiDay()) { au.day = aiDay(); au.n = 0; au.last = {}; }
  au.last = au.last || {}; const k = ev.sym + '|' + (ev.tf || ''), now = Date.now();
  if ((au.n || 0) >= (au.max || 5) || (au.last[k] && now - au.last[k] < 60 * 60e3) || a.n >= a.limit) return null;
  au.n = (au.n || 0) + 1; au.last[k] = now; a.auto = au; await KV.put('ai', JSON.stringify(a));
  let kl = null; try { kl = await klines(ev.code, ev.tf || '1h', 150, 'bybit'); } catch (_) {}
  const bars = kl && kl.bars ? kl.bars : [];
  const ctx = { ereignis: ev.title + (ev.body ? ' · ' + ev.body : ''), kurs: bars.length ? bars[bars.length - 1].c : null, kerzen: bars.map(b => [b.t, b.o, b.h, b.l, b.c]) };
  const r = await aiRun(env, { sym: ev.sym, tf: ev.tf || '1h', model: au.model || 'fast', ctx, auto: ev.title,
    q: `Automatische Kurz-Einschätzung nach diesem Signal der App: „${ev.title}${ev.body ? ' · ' + ev.body : ''}“. Schreib in „kurz“ höchstens 2 Sätze: Ist das Signal tragfähig, und worauf sollte man jetzt achten? Szenarien knapp halten.` });
  if (r && r.ok) {
    const sz = (r.res.szenarien || [])[0], dir = sz && sz.richtung ? ' · ' + sz.richtung + (sz.wahrscheinlichkeit != null ? ' ' + sz.wahrscheinlichkeit + ' %' : '') : '';
    const body = String(r.res.kurz || r.res.welle || '').replace(/\s+/g, ' ').slice(0, 220) + dir;
    await pushAll(env, { kind: 'live', title: `🧠 Claude: ${ev.sym.replace(/\/USDT?$/, '')} ${ev.tf || ''}`.trim(), body, tag: 'ai-' + now, nav: { sym: ev.sym, tf: ev.tf || null, tab: 'chart' } }, false);
  }
  return r;
}
async function aiRun(env, b) {
  if (!env.ANTHROPIC_API_KEY) return { error: 'nokey', msg: 'Auf dem Server ist noch kein ANTHROPIC_API_KEY eingetragen' };
  const KV = env.WDESK, a = KV ? await aiLoad(KV) : { n: 0, limit: 20, hist: [] };
  if (a.n >= a.limit) return { error: 'limit', msg: `Tageslimit erreicht (${a.n}/${a.limit}) – morgen wieder oder Limit erhöhen` };
  const model = AI_MODELS[b.model] || AI_MODELS.std;
  if (b.kind === 'bots') { // 📊 Bot-Auswertung: kurze Einschätzung als Text
    let r, j; const sys = 'Du bist ein nüchterner Trading-Coach. Der Nutzer handelt Krypto-Perpetuals mit Elliott-Wellen-Bots. Du bekommst Statistiken seiner geschlossenen Bot-Trades (R = Vielfaches des Risikos). Antworte auf Deutsch, kurz (max. 12 Sätze oder Stichpunkte), konkret und ehrlich. Nenne, was gut läuft, was Geld kostet, und 2–4 konkrete Einstellungs-Vorschläge. Weise auf zu kleine Stichproben (unter 20 Trades) hin. Keine Gewinnversprechen, keine Anlageberatung.';
    try { r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' }, body: JSON.stringify({ model, max_tokens: 1500, system: sys, messages: [{ role: 'user', content: 'Statistik (JSON):\n' + JSON.stringify(b.ctx || {}).slice(0, 40000) }] }) }); j = await r.json(); }
    catch (e) { return { error: 'network', msg: 'Claude nicht erreichbar: ' + (e.message || e) }; }
    if (!r.ok || !j || j.type === 'error') { const m = j && j.error ? j.error.message : 'HTTP ' + r.status; return { error: 'api', msg: m }; }
    const text = (j.content || []).filter(c => c.type === 'text').map(c => c.text).join('\n').trim(); if (!text) return { error: 'leer', msg: 'Keine Antwort' };
    a.n++; if (KV) await KV.put('ai', JSON.stringify(a)); return { ok: true, text, n: a.n, limit: a.limit };
  }
  const content = [];
  if (b.img && /^data:image\/(jpeg|png);base64,/.test(b.img) && b.img.length < 1.5e6) { const m = b.img.match(/^data:(image\/(?:jpeg|png));base64,(.*)$/); content.push({ type: 'image', source: { type: 'base64', media_type: m[1], data: m[2] } }); }
  let txt = `Paar: ${b.sym} · Zeiteinheit: ${b.tf}\nDaten der App (JSON):\n${JSON.stringify(b.ctx || {}).slice(0, 60000)}`;
  if (b.prev) txt += `\n\nDeine letzte Analyse dazu:\n${JSON.stringify(b.prev).slice(0, 6000)}`;
  txt += b.q ? `\n\nFrage des Nutzers: ${String(b.q).slice(0, 1000)}` : '\n\nBitte analysiere den Chart.';
  content.push({ type: 'text', text: txt });
  let r, j;
  try {
    r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' }, body: JSON.stringify({ model, max_tokens: 6000, system: AI_SYS, tools: [AI_TOOL], tool_choice: { type: 'tool', name: 'analyse' }, messages: [{ role: 'user', content }] }) });
    j = await r.json();
  } catch (e) { return { error: 'network', msg: 'Claude nicht erreichbar: ' + (e.message || e) }; }
  if (!r.ok || !j || j.type === 'error') { const m = j && j.error ? j.error.message : 'HTTP ' + r.status; return { error: 'api', msg: (r.status === 401 ? 'Schlüssel ungültig – ' : r.status === 429 ? 'Zu viele Anfragen – ' : /credit|balance/i.test(m) ? 'Kein Guthaben im Anthropic-Konto – ' : '') + m }; }
  const tu = (j.content || []).find(c => c.type === 'tool_use' && c.input);
  let res = tu ? tu.input : aiParseText((j.content || []).filter(c => c.type === 'text').map(c => c.text).join('\n'));
  if (!Array.isArray(res.szenarien)) res.szenarien = []; if (!Array.isArray(res.risiken)) res.risiken = [];
  if (j.stop_reason === 'max_tokens') res.cut = true;
  if (!res.kurz && !res.welle && !res.szenarien.length) return { error: 'leer', msg: 'Claude hat keine lesbare Antwort geliefert – bitte nochmal versuchen' };
  const usage = j.usage || {};
  a.n++; const h = { t: Date.now(), sym: b.sym, tf: b.tf, model: b.model || 'std', q: b.auto ? '⚡ Auto: ' + String(b.auto).slice(0, 120) : (b.q || null), auto: !!b.auto, res, px: b.ctx && b.ctx.kurs, usage: { in: usage.input_tokens || 0, out: usage.output_tokens || 0 } };
  a.hist.unshift(h); if (a.hist.length > 20) a.hist.length = 20;
  if (KV) await KV.put('ai', JSON.stringify(a));
  return { ok: true, res, usage: h.usage, model, n: a.n, limit: a.limit, t: h.t };
}

// Bybit sperrt manche Cloudflare-Standorte (HTTP 403). Darum laufen alle
// Not-Aus getrennt von Tageslimit und zeitverzögertem Konfigurations-KV.
const bxIsBotEntry = (url, init) => url === HOSTS.demo + '/v5/order/create' && init.method === 'POST' &&
  /^wd/.test(JSON.parse(init.body).orderLinkId || '') && JSON.parse(init.body).reduceOnly !== true;
function bxStopState(kv) {
  const s = kv.get('demo-stop');
  if (s === undefined) return { epoch: 0, active: false };
  if (!s || !Number.isSafeInteger(s.epoch) || s.epoch <= 0 || typeof s.active !== 'boolean') throw new Error('Not-Aus unklar');
  return s;
}
// Bybit-Aufrufe über einen kleinen Baustein, der fest in Westeuropa steht.
async function bxFetch(env, url, init, tmo) { // tmo (ms) nur bei Lese-Abfragen
  const te = () => Object.assign(new Error('keine Antwort in ' + tmo / 1000 + ' s'), { tmo: true });
  if (env.BYEU) {
    let tid;
    try {
      const stub = env.BYEU.get(env.BYEU.idFromName('eu1'), { locationHint: 'weur' });
      const go = (async () => { const r = await stub.fetch('https://eu/proxy', { method: 'POST', body: JSON.stringify({ url, init, tmo, botEpoch: env.__botEpoch }) }); return r.json(); })();
      const j = tmo ? await Promise.race([go, new Promise((_, no) => { tid = setTimeout(() => no(te()), tmo + 1500); })]) : await go;
      if (j && j.ok) { BXVIA.eu = j.colo || 'eu'; return { status: j.status, txt: j.txt }; }
      if (tmo && j && j.tmo) throw te();
    } catch (e) { if (isTmo(e)) throw e; } finally { if (tid) clearTimeout(tid); }
  }
  if (env.BYEU && init?.method === 'POST' && url.endsWith('/v5/order/amend')) throw new Error('Änderung unbestätigt – Order bei Bybit prüfen');
  if (bxIsBotEntry(url, init)) throw new Error('Not-Aus oder Auftragsstatus unklar – Bybit prüfen, kein erneuter Versand');
  BXVIA.eu = null;
  const r = await fetch(url, tmo ? { ...init, signal: AbortSignal.timeout(tmo) } : init); return { status: r.status, txt: await r.text() };
}
const BXVIA = { eu: null };
export class BybitEU {
  constructor(state, env) { this.state = state; this.colo = null; }
  async fetch(req) {
    try {
      if (new URL(req.url).pathname === '/lock') { // kein await dazwischen → atomar
        const { k, own, op, ttl, prio } = await req.json(), now = Date.now(), L = (this.locks = this.locks || {}), c = L[k];
        if (op === 'get') return Response.json({ ok: lockGet(L, k, own, now, Math.min(120e3, +ttl || 55e3), !!prio) });
        if (c && c.own === own) delete L[k]; return Response.json({ ok: true });
      }
      if (new URL(req.url).pathname === '/bot-stop') {
        const { op, epoch } = await req.json(), kv = this.state.storage.kv;
        let s = bxStopState(kv);
        if (op === 'kill') {
          s = { active: true, epoch: s.epoch + 1 };
          kv.put('demo-stop', s);
        } else if (op === 'release') {
          if (!s.active || epoch !== s.epoch) return Response.json({ ok: false }, { status: 409 });
          s = { active: false, epoch: s.epoch + 1 };
          kv.put('demo-stop', s);
        }
        return Response.json({ ok: true, ...s });
      }
      const { url, init, tmo, botEpoch } = await req.json();
      // Synchron bis zum Versand: keine neue Bot-Order aus einem alten Durchlauf.
      if (bxIsBotEntry(url, init)) {
        const s = bxStopState(this.state.storage.kv);
        if (s.active || botEpoch !== s.epoch) return Response.json({ ok: false, error: 'Not-Aus' });
      }
      if (!/^https:\/\/(api(-demo)?\.bybit\.com|api\.bytick\.com|data-api\.binance\.vision|api\.binance\.com|fapi\.binance\.com|www\.okx\.com|www\.deribit\.com)\//.test(url)) return Response.json({ ok: false, error: 'url' });
      let r, txt; try { r = await fetch(url, tmo ? { ...init, signal: AbortSignal.timeout(tmo) } : init); txt = await r.text(); } catch (e) { if (tmo && isTmo(e)) return Response.json({ ok: false, tmo: true, error: 'timeout' }); throw e; }
      if (!this.colo) { try { const t = await (await fetch('https://www.cloudflare.com/cdn-cgi/trace')).text(); this.colo = (t.match(/colo=(\w+)/) || [])[1] || 'eu'; } catch (_) { this.colo = 'eu'; } }
      return Response.json({ ok: true, status: r.status, txt, colo: this.colo });
    } catch (e) { return Response.json({ ok: false, error: String(e && e.message || e) }); }
  }
}

async function bybit(env, which, method, path, params) {
  const key = which === 'live' ? env.BYBIT_KEY : env.BYBIT_DEMO_KEY;
  const sec = which === 'live' ? env.BYBIT_SECRET : env.BYBIT_DEMO_SECRET;
  if (!key || !sec) return { status: 400, body: { error: 'nokey', msg: `Kein ${which === 'live' ? 'Live' : 'Demo'}-Schlüssel auf dem Server eingetragen` } };
  const ts = String(Date.now());
  let url = HOSTS[which] + path, payload = '', init = { method, headers: {} };
  if (method === 'GET') {
    const q = new URLSearchParams();
    Object.keys(params || {}).forEach(k => { if (params[k] !== undefined && params[k] !== null && params[k] !== '') q.append(k, String(params[k])); });
    payload = q.toString();
    if (payload) url += '?' + payload;
  } else {
    payload = JSON.stringify(params || {});
    init.body = payload;
    init.headers['Content-Type'] = 'application/json';
  }
  const sign = await hmac(sec, ts + key + RECV + payload);
  Object.assign(init.headers, { 'X-BAPI-API-KEY': key, 'X-BAPI-TIMESTAMP': ts, 'X-BAPI-RECV-WINDOW': RECV, 'X-BAPI-SIGN': sign });
  let r, txt;
  try { const x = await bxFetch(env, url, init); r = { status: x.status }; txt = x.txt; }
  catch (e) { return { status: 502, body: { error: 'network', msg: 'Bybit nicht erreichbar: ' + e.message } }; }
  let body;
  try { body = JSON.parse(txt); } catch (_) { body = { error: 'http', msg: `Bybit antwortet mit HTTP ${r.status}` + (r.status === 403 ? ' (Zugriff aus diesem Land/Rechenzentrum gesperrt?)' : ''), raw: txt.slice(0, 200) }; }
  return { status: 200, body };
}

// 📈 Wochenbericht als Mitteilung: sonntags ab 18 Uhr (deutsche Zeit), auch wenn die App zu ist
function bkMeta(data) { let n = 0, bots = 0, bal = null; try { const a = JSON.parse(data.wdesk_acct || 'null'); if (a) { n = (a.hist || []).filter(t => !t.replay).length; bots = (a.bots || []).length; bal = a.bal; } } catch (_) {} return { n, bots, bal, kb: Math.round(JSON.stringify(data).length / 1024) }; }
// ☀️ Morgen-Bericht: täglich zur gewählten Uhrzeit (Berlin) – gestern, jetzt offen, Hinweise
async function mrRun(env, opt = {}) {
  const KV = env.WDESK; if (!KV) return null; const c = (await KV.get('mrcfg', 'json')) || { on: true, h: 8 };
  const now = opt.now || Date.now(), P = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Berlin', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(now)).map(x => [x.type, x.value]));
  // 🔄 am 1. des Monats ab 9 Uhr einmal an die Coin-Prüfung erinnern (auch wenn der Morgen-Bericht aus ist)
  if (!opt.force && P.day === '01' && +P.hour >= 9) { const mk = `${P.year}-${P.month}`; if ((await KV.get('rotn')) !== mk) { await KV.put('rotn', mk); const cf = (await KV.get('bxcfg', 'json')) || {}, run = Object.values(cf.bots || {}).filter(b => b && b.state === 'run' && b.type === 'elliott').length;
    if (run) await pushAll(env, { title: '🔄 Monatliche Coin-Prüfung', body: `${run} Elliott-Bots laufen. Öffne Bots → „Coin-Prüfung“: Die App rechnet 6 Monate auf 20 Coins und schlägt Tausch-Kandidaten vor (1–3 Min.).`, tag: 'rot-' + mk }, false); } }
  if (c.on === false && !opt.force) return { off: true };
  const day = `${P.year}-${P.month}-${P.day}`; if (!opt.force) { if (+P.hour < (+c.h || 8)) return null; if ((await KV.get('mrn')) === day) return null; await KV.put('mrn', day); }
  const mid = now - ((+P.hour) * 60 + (+P.minute)) * 60e3, y0 = mid - 864e5, y1 = mid; // gestern 00:00–24:00 (Berlin, auf die Minute)
  const R = v => (v >= 0 ? '+' : '') + v.toFixed(1).replace('.', ',') + ' R', part = (A, nm) => { if (!A.length) return null; const w = A.filter(t => (t.pnl || 0) > 0).length, pnl = A.reduce((a, t) => a + (+t.pnl || 0), 0), sr = A.reduce((a, t) => a + (isFinite(t.R) ? +t.R : 0), 0);
    return `${nm}: ${bxMoney(pnl)} (${R(sr)}) · ${A.length} Trade${A.length > 1 ? 's' : ''} · ${Math.round(w / A.length * 100)} % Treffer`; };
  const bx = (await KV.get('bx', 'json')) || { pos: [], hist: [] }, Hb = (bx.hist || []).filter(t => t.t1 >= y0 && t.t1 < y1);
  const snap = await snapGet(env), acct = snap && snap.data ? jp(snap.data.wdesk_acct) : null, Hs = (acct && Array.isArray(acct.hist) ? acct.hist : []).filter(t => !t.replay && t.ex !== 'bybit' && t.t1 >= y0 && t.t1 < y1);
  const lines = [part(Hb, '🟠 Bybit Demo'), part(Hs, 'Spielgeld')].filter(Boolean); if (!lines.length) lines.push('Gestern keine abgeschlossenen Trades.');
  const all = [...Hb, ...Hs].filter(t => isFinite(t.pnl)).sort((a, b) => b.pnl - a.pnl);
  if (all.length > 1) lines.push(`Bester: ${String(all[0].label || '').replace(/ 🤖.*| 🟠/g, '')} ${bxMoney(all[0].pnl)} · Schwächster: ${String(all[all.length - 1].label || '').replace(/ 🤖.*| 🟠/g, '')} ${bxMoney(all[all.length - 1].pnl)}`);
  // jetzt offen (Bybit Demo)
  const op = (bx.pos || []).filter(p => !p.close && !p.gone); if (op.length) { let up = null; if (env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET) { try { const pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', settleCoin: 'USDT' }); up = (pl.list || []).reduce((a, x) => a + bxNum(x.unrealisedPnl, 0), 0); } catch (_) {} }
    const rk = op.reduce((a, p) => a + (+p.risk$ || 0), 0); lines.push(`Offen: ${op.length} Position${op.length > 1 ? 'en' : ''} · Risiko ${bxMoney(rk).replace('+', '')}${up != null ? ` · offen ${bxMoney(up)}` : ''}`); }
  else lines.push('Offen: keine Bybit-Demo-Positionen.');
  // Hinweise
  try { const L = (await KV.get('elog', 'json')) || { l: [] }, E = (L.l || []).filter(x => !x.kn && x.t >= now - 864e5); if (E.length) lines.push(`⚠️ ${E.length === 1 ? '1 neuer Fehler' : E.length + ' neue Fehler'} – z. B. ${E[0].m.slice(0, 60)}`); } catch (_) {}
  Object.entries(bx.bots || {}).filter(([k, v]) => /^mp-/.test(k) && v && /Fenster|handelt/.test(v.last || '')).forEach(([k, v]) => lines.push(`🧲 ${k.slice(3)}: ${String(v.last).replace(/^wartet auf Fenster: /, '').slice(0, 90)}`));
  if (P.day === '01') lines.push('🔄 Monatliche Coin-Prüfung fällig – App öffnen (Bots).');
  await pushAll(env, { title: `☀️ Morgen-Bericht ${P.day}.${P.month}.`, body: lines.join('\n'), tag: 'mr-' + day, nav: { act: 'rep' } }, false);
  return { ok: true, lines };
}
async function repRun(env, opt = {}) {
  const KV = env.WDESK; if (!KV) return null; const now = opt.now || Date.now();
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Berlin', weekday: 'short', hour: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(now)).map(x => [x.type, x.value]));
  if (p.weekday !== 'Sun' || +p.hour < 18) return null;
  const wk = bxDay(now); const last = await KV.get('repn'); if (last === wk) return null;
  await KV.put('repn', wk);
  const snap = await snapGet(env); const acct = snap && snap.data ? jp(snap.data.wdesk_acct) : null;
  const L = (acct && Array.isArray(acct.hist) ? acct.hist : []).filter(t => !t.replay && t.t1 >= now - 7 * 864e5);
  if (!L.length) return { n: 0 };
  const part = (A, nm) => { if (!A.length) return null; const w = A.filter(t => t.R > 0).length, pnl = A.reduce((a, t) => a + (t.pnl || 0), 0), sR = A.reduce((a, t) => a + (t.R || 0), 0);
    return `${nm}: ${A.length} Trade${A.length > 1 ? 's' : ''} · ${Math.round(w / A.length * 100)} % Treffer · ${bxMoney(pnl)} (${sR >= 0 ? '+' : ''}${sR.toFixed(1).replace('.', ',')} R)`; };
  const G = {}; L.filter(t => t.bot != null).forEach(t => { (G[t.bot] || (G[t.bot] = [])).push(t); });
  const bots = Object.values(G).map(a => ({ l: String(a[0].label || 'Bot').replace(/ 🤖.*| 🟠| 🔴/g, '') + (a[0].ex === 'bybit' ? ' 🟠' : ''), n: a.length, s: a.reduce((x, t) => x + (isFinite(t.R) ? t.R : 0), 0) })).sort((x, y) => y.s - x.s);
  const bb = bots.length && bots[0].s > 0 ? `🏆 Bester Bot: ${bots[0].l} (${bots[0].s >= 0 ? '+' : ''}${bots[0].s.toFixed(1).replace('.', ',')} R)` : null;
  const body = [part(L.filter(t => t.ex !== 'bybit'), 'Spielgeld'), part(L.filter(t => t.ex === 'bybit'), '🟠 Bybit'), bb].filter(Boolean).join(' · ') + ' – antippen für Details';
  await pushAll(env, { kind: 'report', title: '📈 Dein Wochenbericht', body, tag: 'rep-' + wk, nav: { act: 'rep' } }, false);
  return { n: L.length };
}

export default {
  async scheduled(event, env, ctx) { KENV = env; kvWrap(env); SNAPC = null; SNAPON = true; const c = n => e => { elogPush('server', `${n}: ${e && e.message || e}`, true); return null; }; ctx.waitUntil(Promise.all([hbRun(env).catch(c('Wächter')), etfRun(env).catch(c('ETF-Zuflüsse')), ghRun(env).catch(c('GitHub-Anstoß')), watchRun(env).catch(c('Alarme')), engRun(env).catch(c('Automatik')), bxRun(env).catch(c('Bybit-Demo-Lauf')), optRun(env).catch(c('Options-Schnappschuss')), whRun(env).catch(c('Gefolgte Trader')), hlwRun(env).catch(c('Hyperliquid-Wale')), ntsRun(env).catch(c('Server-Mitteilungen')), repRun(env).catch(c('Bericht')), mrRun(env).catch(c('Morgen-Bericht')), eqRun(env).catch(c('Kontostand')), ...(env.BYBIT_KEY && env.BYBIT_SECRET && env.WDESK ? [bxRun(liveEnv(env)).catch(c('Bybit-LIVE-Lauf')), eqRun(liveEnv(env)).catch(c('Kontostand LIVE'))] : [])]).then(() => szRun(env).catch(() => null)).then(() => elogFlush(env)).catch(() => null)); },
  async fetch(req, env, ctx) {
    KENV = env; kvWrap(env);
    const h = cors(env, req);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: h });
    const url = new URL(req.url);
    try {
      if (url.pathname === '/' || url.pathname === '/ping')
        return json(h, { ok: true, app: 'wellen-desk', version: VERSION, colo: (req.cf && req.cf.colo) || null, country: (req.cf && req.cf.country) || null });

      if (url.pathname === '/health') { if (!env.WDESK) return json(h, { ok: false, error: 'nokv' }, 500); const r = await hbCheck(env); return json(h, { ...r, version: VERSION }, r.ok ? 200 : 503); }

      if (url.pathname === '/login' && req.method === 'POST') {
        if (!env.APP_PASSWORD || !env.TOKEN_SECRET) return json(h, { error: 'setup', msg: 'APP_PASSWORD und TOKEN_SECRET fehlen in Cloudflare' }, 500);
        const b = await req.json().catch(() => ({}));
        // Schutz gegen Raten: 5 Fehlversuche je Internet-Adresse → 15 Min. gesperrt (+ Push an dich)
        const KVl = env.WDESK, ip = (req.headers.get('CF-Connecting-IP') || 'x').slice(0, 64), lk = 'lf:' + ip, now = Date.now();
        let lf = null; try { lf = KVl ? await KVl.get(lk, 'json') : null; } catch (_) {}
        if (lf && lf.u > now) return json(h, { error: 'auth', msg: `Zu viele Fehlversuche – Anmeldung gesperrt bis ${new Date(lf.u).toLocaleTimeString('de-DE', { timeZone: 'Europe/Berlin', hour: '2-digit', minute: '2-digit' })} Uhr` }, 429);
        if (!safeEq(b.password, env.APP_PASSWORD)) {
          await new Promise(r => setTimeout(r, 1200));
          const f = { n: (lf && now - lf.t < 15 * 60e3 ? lf.n : 0) + 1, t: lf && now - lf.t < 15 * 60e3 ? lf.t : now, u: 0 };
          if (f.n >= 5) { f.u = now + 15 * 60e3; try { await pushAll(env, { title: '🔐 Anmeldung gesperrt', body: `5 falsche Passwörter in kurzer Zeit – 15 Min. gesperrt. Warst du das nicht, ändere APP_PASSWORD in Cloudflare.`, sym: '' }); } catch (_) {} }
          try { if (KVl) await KVl.put(lk, JSON.stringify(f), { expirationTtl: 3600 }); } catch (_) {}
          return json(h, { error: 'auth', msg: f.u ? 'Zu viele Fehlversuche – 15 Min. gesperrt' : `Falsches Passwort (noch ${5 - f.n} Versuche)` }, 401);
        }
        if (lf) { try { await KVl.delete(lk); } catch (_) {} }
        return json(h, { ok: true, token: await makeToken(env, 168), hours: 168, demo: !!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET), live: !!(env.BYBIT_KEY && env.BYBIT_SECRET) });
      }

      // Ab hier nur mit gültigem Token
      const tok = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
      if (!(await checkToken(env, tok))) return json(h, { error: 'auth', msg: 'Anmeldung abgelaufen – bitte neu entsperren' }, 401);

      // ---- Marktdaten-Weiterleitung (nur öffentliche Daten, feste Liste von Adressen) – Börsen blockieren solche Abrufe direkt aus der Web-App ----
      if (url.pathname === '/px' && req.method === 'GET') {
        let u; try { u = new URL(url.searchParams.get('u') || ''); } catch (_) { return json(h, { error: 'bad', msg: 'Adresse fehlt' }, 400); }
        const okHost = ['www.okx.com', 'api.gateio.ws', 'fx-api.gateio.ws', 'api.coingecko.com', 'www.deribit.com', 'api.bybit.com', 'eapi.binance.com', 'fapi.binance.com', 'api.binance.com'];
        const okPath = u.hostname === 'api.coingecko.com' ? /^\/api\/v3\/(coins\/markets|global)$/.test(u.pathname) : u.hostname === 'www.deribit.com' ? /^\/api\/v2\/public\/(get_book_summary_by_currency|get_volatility_index_data)$/.test(u.pathname) : u.hostname === 'api.bybit.com' ? (u.pathname === '/v5/market/tickers' && ['option', 'linear'].includes(u.searchParams.get('category'))) || /^\/v5\/market\/(account-ratio|open-interest|kline)$/.test(u.pathname) : u.hostname === 'eapi.binance.com' ? /^\/eapi\/v1\/(exchangeInfo|openInterest|mark|index)$/.test(u.pathname) : u.hostname === 'fapi.binance.com' ? /^\/(futures\/data\/(topLongShortPositionRatio|topLongShortAccountRatio|globalLongShortAccountRatio|takerlongshortRatio|openInterestHist)|fapi\/v1\/(premiumIndex|klines))$/.test(u.pathname) : u.hostname === 'api.binance.com' ? u.pathname === '/api/v3/klines' : u.hostname === 'www.okx.com' ? /^\/api\/v5\/(market\/(index-tickers|tickers|ticker|candles|history-candles)|public\/[a-z-]+|rubik\/stat\/[a-z/-]+)$/.test(u.pathname) : /^\/api\/v4\/futures\/usdt\/(contract_stats|contracts(\/[A-Z0-9_]+)?|candlesticks|tickers)$/.test(u.pathname);
        if (u.protocol !== 'https:' || !okHost.includes(u.hostname) || !okPath) return json(h, { error: 'bad', msg: 'Adresse nicht erlaubt' }, 400);
        // fremde Quellen höchstens 8 s abwarten – sonst hängt die App bis zu ihrem eigenen Zeitlimit
        // letzte gute Antwort 30 Min. aufheben: antwortet die Quelle nicht oder bremst (429), kommt diese statt eines Fehlers
        const CK = new Request('https://wd-px.cache/' + encodeURIComponent(u.toString())), CH = typeof caches !== 'undefined' ? caches.default : null;
        const old = async () => { try { const m = CH && await CH.match(CK); if (!m) return null; const t0 = +m.headers.get('x-wd-t') || 0; if (Date.now() - t0 > 30 * 60e3) return null;
          return new Response(await m.text(), { status: 200, headers: { ...h, 'Content-Type': 'application/json', 'X-WD-Alt': String(Math.round((Date.now() - t0) / 6e4)) } }); } catch (_) { return null; } };
        let r, t; try { r = await fetch(u.toString(), { headers: { 'Accept': 'application/json', 'User-Agent': 'wellen-desk' }, cf: { cacheTtl: 30 }, signal: AbortSignal.timeout(8000) }); t = await r.text(); }
        catch (e) { const o = await old(); if (o) return o; return json(h, { error: 'up', msg: u.hostname + (e && (e.name === 'TimeoutError' || e.name === 'AbortError') ? ' antwortet nicht (8 s)' : ' nicht erreichbar') }, 504); }
        if (r.ok && u.hostname === 'www.okx.com') { try { const c = JSON.parse(t).code; if (c != null && String(c) !== '0') { const o = await old(); if (o) return o; } } catch (_) {} } // OKX meldet Bremse auch mit HTTP 200
        if (!r.ok) { const o = await old(); if (o) return o; return json(h, { error: 'up', msg: u.hostname + ' antwortet mit HTTP ' + r.status }, 502); }
        if (CH && !(u.hostname === 'www.okx.com' && /"code":"[1-9]/.test(t))) { const p = CH.put(CK, new Response(t, { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=1800', 'x-wd-t': String(Date.now()) } })).catch(() => null); if (ctx && ctx.waitUntil) ctx.waitUntil(p); }
        return new Response(t, { status: 200, headers: { ...h, 'Content-Type': 'application/json' } });
      }

      // ---- ⚖️ Options-Verlauf + Max-Pain-Bot ----
      if (url.pathname === '/wh/inb' && req.method === 'GET') { // Meldungen der gefolgten Hyperliquid-Trader (vom Server erkannt)
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        return json(h, { ok: true, list: (await KV.get('whinb', 'json')) || [] });
      }
      if (url.pathname === '/opt/snap' && req.method === 'GET') {
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        const cur = url.searchParams.get('cur') === 'ETH' ? 'ETH' : 'BTC', arr = (await KV.get('osnap:' + cur, 'json')) || [], mpc = (await KV.get('mpcfg', 'json')) || {}, bx = (await KV.get('bx', 'json')) || {};
        const hist = (bx.hist || []).filter(e => e.flt).map(e => ({ t1: e.t1, label: e.label, dir: e.dir, R: e.R, pnl: e.pnl, flt: e.flt })), mph = (bx.hist || []).filter(e => e.strat === 'mp' && e.sym === cur + '/USDT');
        return json(h, { ok: true, cur, list: arr.slice(-24 * 60), n: arr.length, bot: mpc[cur] || null, st: (bx.bots || {})['mp-' + cur] || null, pos: (bx.pos || []).filter(p => p.strat === 'mp' && p.mpCur === cur).map(p => ({ dir: p.dir, entry: p.entry, sl: p.sl, tps: p.tps.map(t => t.pb || t.p), texp: p.texp, t0: p.t0 })), mph, flt: hist });
      }
      if (url.pathname === '/opt/push' && req.method === 'POST') { // App liefert Daten nach, wenn der Server die Börsen nicht erreicht
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        const b = await req.json().catch(() => ({})), cur = b.cur === 'ETH' ? 'ETH' : 'BTC', x = b.snap || {}, now = Date.now();
        if (!(x.px > 0) || !x.big) return json(h, { error: 'bad', msg: 'unvollständig' }, 400);
        const k = 'osnap:' + cur, arr = (await KV.get(k, 'json')) || [], last = arr[arr.length - 1];
        const clean = { t: now, cur, px: +x.px, dvol: x.dvol != null ? +x.dvol : null, oi: Math.round(+x.oi || 0), pc: x.pc != null ? +x.pc : null, src: x.src || {}, cw: +x.cw || null, pw: +x.pw || null, P: x.P || {}, by: 'app',
          big: { t: +x.big.t, mp: +x.big.mp, oi: Math.round(+x.big.oi || 0), pc: x.big.pc != null ? +x.big.pc : null, cw: +x.big.cw || null, pw: +x.big.pw || null }, near: x.near ? { t: +x.near.t, mp: +x.near.mp, oi: Math.round(+x.near.oi || 0) } : null };
        if (last && now - last.t < 50 * 60e3 && last.big && last.px) return json(h, { ok: true, skip: 'frisch' });
        if (last && now - last.t < 50 * 60e3 && !(last.big && last.px)) arr[arr.length - 1] = { ...clean, t: last.t, e: last.e }; else arr.push(clean);
        if (arr.length > 2200) arr.splice(0, arr.length - 2200); await KV.put(k, JSON.stringify(arr)); return json(h, { ok: true });
      }
      if (url.pathname === '/mr/cfg') {
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        let c = (await KV.get('mrcfg', 'json')) || { on: true, h: 8 };
        if (req.method === 'POST') { const b = await req.json().catch(() => ({})); if (b.test) return json(h, await mrRun(env, { force: true })); c = { on: b.on !== false, h: [6, 7, 8, 9, 10].includes(+b.h) ? +b.h : 8 }; await KV.put('mrcfg', JSON.stringify(c)); }
        return json(h, { ok: true, cfg: c });
      }
      if (url.pathname === '/elog') {
        const KV = env.WDESK; if (!KV) return json(h, { ok: true, l: [] });
        if (req.method === 'POST') { const b = await req.json().catch(() => ({})); if (b.clear) await KV.put('elog', JSON.stringify({ w: Date.now(), l: [] })); }
        const L = (await KV.get('elog', 'json')) || { l: [] }, day = new Date().toISOString().slice(0, 10); return json(h, { ok: true, l: L.l || [], kvw: L.c && L.c.d === day ? L.c.n + KVW : KVW, sz: (await KV.get('kvsz', 'json')) || null });
      }
      if (url.pathname === '/cp/cfg') {
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        let c = (await KV.get('cpcfg', 'json')) || {};
        if (req.method === 'POST') {
          if (!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET)) return json(h, { error: 'nokey', msg: 'Bybit-Demo-Schlüssel fehlt im Server' }, 400);
          const b = await req.json().catch(() => ({}));
          const ws = (Array.isArray(b.wallets) ? b.wallets : []).filter(w => w && /^0x[0-9a-fA-F]{40}$/.test(w.a)).slice(0, 10).map(w => ({ a: w.a.toLowerCase(), n: String(w.n || '').slice(0, 24) }));
          // Risiko je Kopie: fester $-Betrag (Standard 100 $) oder – mit usd:null – % vom Konto; ohne Angabe bleibt die bisherige Wahl
          const usd = b.usd === null ? null : +b.usd > 0 ? Math.min(1000, Math.max(5, Math.round(+b.usd))) : c.usd;
          c = { on: !!b.on, risk: Math.min(2, Math.max(.1, +b.risk || .5)), slp: Math.min(10, Math.max(1, +b.slp || 3)), usd, wallets: ws, t: Date.now() }; await KV.put('cpcfg', JSON.stringify(c));
        }
        const bx = (await KV.get('bx', 'json')) || {};
        const rank = {}; (bx.hist || []).filter(e => e.strat === 'cp').forEach(e => { let a = e.cpA; if (!a) { const w = (c.wallets || []).find(w => w.n && String(e.label || '').includes('🐋' + w.n)); a = w ? w.a : null; } if (!a) return; const r = rank[a] || (rank[a] = { n: 0, w: 0, pnl: 0, R: 0, n30: 0, R30: 0 }); r.n++; if (e.pnl > 0) r.w++; r.pnl += +e.pnl || 0; r.R += isFinite(e.R) ? +e.R : 0; if (e.t1 >= Date.now() - 30 * 864e5) { r.n30++; r.R30 += isFinite(e.R) ? +e.R : 0; } });
        return json(h, { ok: true, cfg: { ...c, usdE: cpUsd(c) }, rank, st: (bx.bots || {}).cp || null, pos: (bx.pos || []).filter(p => p.strat === 'cp').map(p => ({ label: p.label, dir: p.dir, entry: p.entry, sl: p.sl, t0: p.t0, close: p.close || null })), hist: (bx.hist || []).filter(e => e.strat === 'cp').slice(0, 20).map(e => ({ label: e.label, dir: e.dir, pnl: e.pnl, R: e.R, t1: e.t1, why: e.why })) });
      }
      if (url.pathname === '/opt/bot' && req.method === 'POST') {
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        if (!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET)) return json(h, { error: 'nokey', msg: 'Bybit-Demo-Schlüssel fehlt im Server' }, 400);
        const b = await req.json().catch(() => ({})), cur = b.cur === 'ETH' ? 'ETH' : 'BTC', mpc = (await KV.get('mpcfg', 'json')) || {};
        mpc[cur] = { on: !!b.on, risk: Math.min(1, Math.max(.1, +b.risk || .5)), lev: Math.min(10, Math.max(1, Math.round(+b.lev || 5))), t: Date.now() }; await KV.put('mpcfg', JSON.stringify(mpc));
        return json(h, { ok: true, bot: mpc[cur] });
      }

      if (url.pathname === '/hlw' && req.method === 'GET') { // 🐋 Hyperliquid-Wale (Netto-Positionen, stündlich vom Server)
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        const o = (await KV.get('hlw', 'json')) || {}; return json(h, { ok: true, t: o.t || 0, err: o.err || null, n: o.n || 0, ok_n: o.ok || 0, src: o.src || null, h: o.h || [] });
      }
      // ---- 📈 Trendfolger (nur Bybit Demo) ----
      if (url.pathname === '/tf/state' && req.method === 'GET') {
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        const c = tfCfg(await KV.get('tfcfg', 'json')), bx = (await KV.get('bx', 'json')) || {}, st = (bx.bots || {}).tf || null, P = (bx.pos || []).filter(p => p.strat === 'tf'), now = Date.now();
        let up = {}; if (P.length && env.BYBIT_DEMO_KEY) { try { const pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', settleCoin: 'USDT', limit: '200' }); (pl.list || []).forEach(x => { if (bxNum(x.size, 0) > 0) up[x.symbol] = { u: bxNum(x.unrealisedPnl, 0), m: bxNum(x.markPrice, 0), sl: bxNum(x.stopLoss, 0) }; }); } catch (_) { up = null; } }
        return json(h, { ok: true, cfg: c, st, cyc: +tfCyc(now).toFixed(1), pause: tfInPause(tfCyc(now)), keys: !!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET),
          pos: P.map(p => ({ sym: p.sym, entry: p.entry, sl: (up && up[p.code] && up[p.code].sl) || p.sl, qty: p.qty0b, t0: p.t0, r$: p.risk$, u: up && up[p.code] ? up[p.code].u : null, m: up && up[p.code] ? up[p.code].m : null, close: p.close || p.closing || null })),
          hist: (bx.hist || []).filter(e => e.strat === 'tf').slice(0, 30).map(e => ({ sym: e.sym, entry: e.entry, exit: e.exit, pnl: e.pnl, R: e.R, why: e.why, t0: e.t0, t1: e.t1 })) });
      }
      if (url.pathname === '/tf/cfg' && req.method === 'POST') {
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        if (!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET)) return json(h, { error: 'nokey', msg: 'Bybit-Demo-Schlüssel fehlt im Server' }, 400);
        const b = await req.json().catch(() => ({})), o = tfCfg(await KV.get('tfcfg', 'json')), n = tfCfg({ ...o, ...['on', 'risk', 'cycOff', 'vol', 'pro', 'max'].reduce((a, k) => (b[k] != null ? (a[k] = b[k], a) : a), {}), t: Date.now() });
        await KV.put('tfcfg', JSON.stringify(n)); return json(h, { ok: true, cfg: n });
      }

      // ---- Geräte-Abgleich (Cloudflare KV, Binding-Name WDESK) ----
      if (url.pathname.startsWith('/sync')) {
        const KV = env.WDESK;
        if (!KV) return json(h, { error: 'nokv', msg: 'Speicher fehlt: in Cloudflare unter Bindings einen KV-Namespace mit dem Namen WDESK verbinden' }, 400);
        const head = (await KV.get('head', 'json')) || { v: 0, t: 0, dev: null, name: null, lead: null };
        if (url.pathname === '/sync/head') return json(h, { ...head, hb: ((await KV.get('hb', 'json')) || {}).t || null });
        // 🗂 Datensicherung: 7 Tageskopien (rollierend), je Tag höchstens alle 3 Std. erneuert
        if (url.pathname === '/sync/bk' && req.method === 'GET') return json(h, { list: (await KV.get('bkidx', 'json')) || [] });
        if (url.pathname.startsWith('/sync/bk/') && req.method === 'GET') { const d = url.pathname.slice(9).replace(/[^0-9-]/g, ''); const x = await KV.get('bk:' + d, 'json'); if (!x) return json(h, { error: 'notfound', msg: 'Sicherung nicht gefunden' }, 404); return json(h, { data: x.data, t: x.t, d, head }); }
        if (url.pathname === '/sync' && req.method === 'GET') {
          const snap = (await KV.get('snap', 'json')) || { v: 0, data: null };
          return json(h, { head, data: snap.data, v: snap.v });
        }
        const b = await req.json().catch(() => ({}));
        if (url.pathname === '/sync/lead' && req.method === 'POST') {
          head.lead = { id: String(b.dev || ''), name: String(b.name || ''), t: Date.now() };
          await KV.put('head', JSON.stringify(head));
          return json(h, head);
        }
        if (url.pathname === '/sync' && req.method === 'POST') {
          if (b.base !== head.v && !b.force) return json(h, { error: 'conflict', msg: 'Neuerer Stand auf dem Server', head }, 409);
          if (!b.data || typeof b.data !== 'object') return json(h, { error: 'bad', msg: 'Keine Daten' }, 400);
          const meta = bkMeta(b.data);
          // Schutz: ein fast leerer Stand überschreibt keinen vollen ohne Rückfrage
          if (head.meta && head.meta.n >= 10 && meta.n < head.meta.n * 0.5 && !b.shrinkOk) return json(h, { error: 'shrink', msg: `Auf dem Server liegen ${head.meta.n} Trades, dieses Gerät hat nur ${meta.n}`, old: head.meta, now: meta }, 409);
          const v = head.v + 1, t = Date.now();
          await KV.put('snap', JSON.stringify({ v, data: b.data }));
          try { const dk = bxDay(t); let idx = (await KV.get('bkidx', 'json')) || []; const cur = idx.find(x => x.d === dk);
            if (!cur || t - cur.t > 3 * 36e5) { await KV.put('bk:' + dk, JSON.stringify({ t, data: b.data })); idx = [{ d: dk, t, ...meta }, ...idx.filter(x => x.d !== dk)].sort((a, c) => c.t - a.t); for (const x of idx.slice(7)) await KV.delete('bk:' + x.d); await KV.put('bkidx', JSON.stringify(idx.slice(0, 7))); } } catch (_) {}
          const nh = { v, t, meta: { ...meta, t }, dev: String(b.dev || ''), name: String(b.name || ''), lead: b.force ? { id: String(b.dev || ''), name: String(b.name || ''), t } : head.lead };
          await KV.put('head', JSON.stringify(nh));
          return json(h, nh);
        }
        return json(h, { error: 'notfound' }, 404);
      }

      // ---- Push vom Server ----
      if (url.pathname.startsWith('/push') || url.pathname === '/watch') {
        const KV = env.WDESK;
        if (!KV) return json(h, { error: 'nokv', msg: 'Speicher fehlt: KV-Namespace WDESK verbinden' }, 400);
        const j = vapidJwk(env);
        if (url.pathname === '/push/key') return j ? json(h, { pub: b64u(vapidPub(j)) }) : json(h, { error: 'novapid', msg: 'VAPID_JWK fehlt in Cloudflare' }, 400);
        if (url.pathname === '/watch' && req.method === 'GET') return json(h, { sent: (await KV.get('sent', 'json')) || {}, watch: (await KV.get('watch', 'json')) || null });
        const b = await req.json().catch(() => ({}));
        if (url.pathname === '/push/sub') {
          if (!b.sub || !b.sub.endpoint || !b.sub.keys) return json(h, { error: 'bad', msg: 'Ungültiges Abo' }, 400);
          const subs = ((await KV.get('subs', 'json')) || []).filter(s => s.endpoint !== b.sub.endpoint && s.dev !== b.dev);
          subs.push({ endpoint: b.sub.endpoint, keys: b.sub.keys, dev: String(b.dev || ''), name: String(b.name || ''), t: Date.now() });
          await KV.put('subs', JSON.stringify(subs.slice(-6)));
          return json(h, { ok: true, n: subs.length });
        }
        // App fragt beim Öffnen: kennt der Server genau dieses Abo noch?
        if (url.pathname === '/push/check') { const subs = (await KV.get('subs', 'json')) || []; return json(h, { ok: true, known: subs.some(s => s.dev === String(b.dev || '') && s.endpoint === b.ep) }); }
        if (url.pathname === '/push/unsub') { const subs = ((await KV.get('subs', 'json')) || []).filter(s => s.dev !== b.dev); await KV.put('subs', JSON.stringify(subs)); return json(h, { ok: true }); }
        if (url.pathname === '/push/test') { if (!j) return json(h, { error: 'novapid', msg: 'VAPID_JWK fehlt in Cloudflare' }, 400); return json(h, await pushAll(env, { title: '📲 Wellen-Desk', body: 'Push vom Server funktioniert ✅', tag: 'test' }, false)); }
        if (url.pathname === '/push/alive') { const a = (await KV.get('alive', 'json')) || {}, dk = String(b.dev || ''), nw = b.on === false ? 0 : Date.now(); if (nw ? (a[dk] && nw - a[dk] < 150e3) : !a[dk]) return json(h, { ok: true, same: true }); a[dk] = nw; await KV.put('alive', JSON.stringify(a)); return json(h, { ok: true }); }
        if (url.pathname === '/watch' && req.method === 'POST') { const items = Array.isArray(b.items) ? b.items.slice(0, 200) : []; await KV.put('watch', JSON.stringify({ t: Date.now(), dev: String(b.dev || ''), items })); return json(h, { ok: true, n: items.length }); }
        if (url.pathname === '/push/run') return json(h, await watchRun(env));
        if (url.pathname === '/push/diag') {
          const subs = (await KV.get('subs', 'json')) || [], w = (await KV.get('watch', 'json')) || { items: [] }, sent = (await KV.get('sent', 'json')) || {}, alive = (await KV.get('alive', 'json')) || {};
          const open = (w.items || []).filter(x => !sent[x.id]), syms = [...new Set(open.map(x => x.sym))].slice(0, 12), px = {};
          await Promise.all(syms.map(async s2 => { px[s2] = await hiLo(s2); }));
          return json(h, { version: VERSION, colo: (req.cf && req.cf.colo) || null, country: (req.cf && req.cf.country) || null, vapid: !!j,
            subs: subs.map(s2 => ({ name: s2.name, dev: s2.dev, host: (() => { try { return new URL(s2.endpoint).host; } catch (_) { return '?'; } })(), t: s2.t })),
            alive, watch: { t: w.t || null, n: (w.items || []).length, open: open.length }, sent: Object.keys(sent).length,
            prices: px, wouldHit: open.filter(x => px[x.sym] && !px[x.sym].err && (x.cond === 'above' ? px[x.sym].h >= x.p : px[x.sym].l <= x.p)).map(x => x.title) });
        }
        return json(h, { error: 'notfound' }, 404);
      }

      // ---- 🧠 Claude-Analyse ----
      if (url.pathname === '/ai/run' && req.method === 'POST') { const b = await req.json().catch(() => ({})); const r = await aiRun(env, b); return json(h, r, r.error ? 400 : 200); }
      if (url.pathname === '/ai/auto' && req.method === 'POST') { const b = await req.json().catch(() => ({})); const r = await aiAuto(env, b); return json(h, r || { ok: false, skip: true }); }
      if (url.pathname === '/ai/state' && req.method === 'POST') {
        const b = await req.json().catch(() => ({})); const KV = env.WDESK; const a = KV ? await aiLoad(KV) : { n: 0, limit: 20, hist: [] };
        if (b.limit != null && KV) { a.limit = Math.max(1, Math.min(200, Math.round(+b.limit) || 20)); await KV.put('ai', JSON.stringify(a)); }
        if (b.auto && KV) { const au = a.auto || {}; if (b.auto.on != null) au.on = !!b.auto.on; if (b.auto.max != null) au.max = Math.max(1, Math.min(30, Math.round(+b.auto.max) || 5)); if (b.auto.model && AI_MODELS[b.auto.model]) au.model = b.auto.model; a.auto = au; await KV.put('ai', JSON.stringify(a)); }
        const au = a.auto || {}; return json(h, { ok: true, key: !!env.ANTHROPIC_API_KEY, n: a.n, limit: a.limit, hist: a.hist, auto: { on: !!au.on, max: au.max || 5, model: au.model || 'fast', n: au.day === aiDay() ? au.n || 0 : 0 } });
      }

      // ---- 🟠 Bybit-Demo-Bots ----
      if (url.pathname.startsWith('/bx/') && req.method === 'POST') {
        { const b0 = await req.clone().json().catch(() => ({})); if (b0.acc === 'live') { const op0 = url.pathname.slice(4); if (!['state', 'hand', 'hist', 'eqh', 'daylim', 'lim', 'mmode'].includes(op0)) return json(h, { error: 'bybit', msg: 'Im Live-Konto nicht möglich (Bots laufen nur im Demo)' }, 400); if (!(env.BYBIT_KEY && env.BYBIT_SECRET)) return json(h, { error: 'bybit', msg: 'Kein Live-Schlüssel auf dem Server (BYBIT_KEY / BYBIT_SECRET)' }, 400); env = liveEnv(env); } }
        const KV = env.WDESK; if (!KV) return json(h, { error: 'nokv', msg: 'Speicher (KV) fehlt' }, 400);
        const T0 = Date.now(), TM = {}, tmk = k => { TM[k] = (TM[k] || 0) + Date.now() - (TM._ || T0); TM._ = Date.now(); };
        const b = await req.json().catch(() => ({})), op = url.pathname.slice(4);
        // Die Sperre muss zuerst greifen, auch wenn KV oder der Bot-Lauf blockiert ist.
        const requested = op === 'kill' ? await bxStop(env, 'kill') : null;
        const cfg = (await KV.get('bxcfg', 'json')) || { bots: {}, map: {} }; tmk('Speicher'); cfg.bots = cfg.bots || {}; cfg.map = cfg.map || {};
        const saveCfg = () => KV.put('bxcfg', JSON.stringify(cfg));
        if (op === 'cfg') { // App meldet ihre Bybit-Bots (ohne Rechenstand)
          const nb = {}; (b.bots || []).forEach(x => { if (x && x.id != null && x.ex === 'bybit') { const o = cfg.bots[x.id] || {}; nb[x.id] = { id: x.id, type: x.type, key: x.key, label: x.label, ex: 'bybit', state: o.uStop ? 'stopped' : x.state, uStop: o.uStop || undefined, tfs: x.tfs, waves: x.waves, dir: x.dir, risk: x.risk, riskUsd: x.riskUsd || 0, kelly: !!x.kelly, sf: !!x.sf, kc: x.kelly && x.kc ? { auto: !!x.kc.auto, bt: x.kc.bt || null, budget: +x.kc.budget || 0, warm: +x.kc.warm || .5, min: +x.kc.min || .25, max: +x.kc.max || 2, stop: +x.kc.stop || 50, pnl0: +x.kc.pnl0 || 0, wd: +x.kc.wd || 0 } : null, lev: x.lev, tp: x.tp, ud: !!x.ud, tp1r: x.tp1r !== false, fine: !!x.fine, fsl: ['eng', 'mittel', 'weit'].includes(x.fsl) ? x.fsl : 'eng', wtf: x.wtf && typeof x.wtf === 'object' ? Object.fromEntries(Object.entries(x.wtf).filter(([t, w]) => (x.tfs || []).includes(t) && w && typeof w === 'object').map(([t, w]) => [t, Object.fromEntries(Object.entries(w).map(([k, v]) => [k, !!v]))])) : null, tfOff: Array.isArray(x.tfOff) ? x.tfOff.filter(t => (x.tfs || []).includes(t)) : [], htf: x.htf, tst: ['now', '1r', 'tp1'].includes(x.tst) ? x.tst : '1r', wr: !!x.wr, wre: ['both', 'zone', 'brk'].includes(x.wre) ? x.wre : 'both', wrx: x.wrx === 'half' ? 'half' : 'stop', wrs: ['S', 'M', 'L'].includes(x.wrs) ? x.wrs : 'M', dev: x.dev || 0, skipFirst: x.skipFirst, trades: 0, pnl: 0, inv: 0, cyc: 0, t0: x.t0, resumeT: o.resumeT || 0 }; } });
          Object.values(cfg.bots).forEach(o => { if (!nb[o.id]) nb[o.id] = { ...o, state: 'stopped' }; });
          cfg.bots = nb; Object.assign(cfg.map, b.map || {}); if (b.dlb != null) cfg.dlb = +b.dlb || 0; if (b.rmax != null) cfg.rmax = +b.rmax || 0; if (b.dmax != null) cfg.dmax = Math.max(0, Math.min(10, parseInt(b.dmax, 10) || 0)); if (b.cal !== undefined) cfg.cal = b.cal && (+b.cal.b > 0 || +b.cal.a > 0) ? { b: Math.max(0, Math.min(240, +b.cal.b || 0)), a: Math.max(0, Math.min(240, +b.cal.a || 0)) } : null; await saveCfg();
        } else if (op === 'stop') { const o = cfg.bots[b.id]; if (o) { o.state = 'stopped'; o.uStop = true; await saveCfg(); } } // von dir gestoppt → bleibt gestoppt, auch wenn ein alter App-Stand ihn noch als laufend meldet
        else if (op === 'resume') { const o = cfg.bots[b.id]; if (o) { o.resumeT = Date.now(); await saveCfg(); } }
        else if (op === 'kill') { /* Sperre liegt bereits im Durable Object. */ }
        else if (op === 'unkill') {
          if (b.dayOnly === true) {
            if (cfg.lock) { cfg.lockSkip = cfg.lock.d; bxClearDayLock(cfg); await saveCfg(); }
          } else if (b.stopEpoch !== undefined) {
            try { await bxStop(env, 'release', b.stopEpoch); } // Tageslimit und Einzelpausen nicht verändern
            catch (_) { return json(h, { error: 'stop', msg: 'Freigabe nicht bestätigt – Status aktualisieren' }, 409); }
          } else {
            if ((await bxStop(env)).active) return json(h, { error: 'stop', msg: 'Not-Aus aktiv – App aktualisieren' }, 409);
            if (cfg.lock) return json(h, { error: 'day', msg: 'Tageslimit bleibt aktiv' }, 409);
            const t = Date.now(); Object.values(cfg.bots).forEach(o => { o.resumeT = t; });
            await saveCfg();
          }
        }
        else if (op === 'daylim') { const v = +b.pct; cfg.dayLim = isFinite(v) ? (env.__live ? Math.max(0.5, Math.min(LIVE_CAP.day, v)) : Math.max(0, Math.min(50, v))) : 3; await saveCfg(); }
        else if (op === 'lim') { if (!env.__live) return json(h, { error: 'notfound' }, 404); const L = b.lim || {}; cfg.lim = { usd: +L.usd || null, lev: +L.lev || null, pos: +L.pos || null }; await saveCfg(); }
        else if (op === 'hand') { const tm = { t0: Date.now() }; try { const r = await bxHand(env, b, { tm }); TM['Warten auf Bot-Lauf'] = tm.wait || 0; TM['Bybit-Order'] = Date.now() - tm.t0 - (tm.wait || 0); TM._ = Date.now(); bxSlow(env, ctx, op, T0, TM, b.act || b.op || ''); const { bx } = await bxLoad(KV); if (env.__live && r.events) r.events = r.events.map(lvTxt); return json(h, { ...r, hist: bx.hist.slice(0, 100), acc: env.__live ? 'live' : 'demo', srv: Date.now() - T0 }); } catch (e) { const el = Date.now() - tm.t0; TM['Warten auf Bot-Lauf'] = tm.wait == null ? el : tm.wait; TM['Bybit-Order'] = tm.wait == null ? 0 : el - tm.wait; bxSlow(env, ctx, op, T0, TM, `${b.act || b.op || ''} – nicht ausgeführt: ${e.message}`); return json(h, { error: 'bybit', msg: e.message }, 400); } }
        else if (op === 'mmode') { // Margin-Modus des Kontos lesen / setzen (Cross = REGULAR_MARGIN, Isoliert = ISOLATED_MARGIN)
          try {
            if (b.set === 'ISOLATED_MARGIN' || b.set === 'REGULAR_MARGIN') {
              const r = await bybit(env, env.__live ? 'live' : 'demo', 'POST', '/v5/account/set-margin-mode', { setMarginMode: b.set }); const bd = r.body || {};
              if (bd.retCode !== 0) { const rs = ((bd.result && bd.result.reasons) || []).map(x => x.reasonMsg).filter(Boolean); return json(h, { error: 'bybit', msg: (rs.length ? rs.join(' · ') : (bd.retMsg || 'Fehler')) + (bd.retCode != null ? ` (${bd.retCode})` : '') }, 400); }
            }
            const inf = await bxCall(env, 'GET', '/v5/account/info', {}); return json(h, { ok: true, mode: inf.marginMode || null });
          } catch (e) { return json(h, { error: 'bybit', msg: e.message }, 400); }
        }
        else if (op === 'eqh') { const L = (await KV.get('eqh', 'json')) || [], from = Date.now() - Math.max(1, Math.min(3650, +b.days || 30)) * 864e5, A = L.filter(x => x[0] >= from), st = Math.max(1, Math.ceil(A.length / 400)); return json(h, { ok: true, list: A.filter((_, i) => i % st === 0 || i === A.length - 1) }); }
        else if (op === 'hist') { try { const r = await bxHistQ(env, b); tmk('Bybit'); bxSlow(env, ctx, op, T0, TM, `${b.kind || 'ord'}, ${b.days || 7} Tage`); return json(h, { ...r, srv: Date.now() - T0 }); } catch (e) { return json(h, { error: 'bybit', msg: e.message }, 400); } }
        else if (op !== 'state') return json(h, { error: 'notfound' }, 404);
        let ran = null; if (op === 'kill') ran = await bxRun(env, { wait: 25 }).catch(e => ({ err: String(e.message || e) })); // Not-Aus: sofort schließen, notfalls kurz auf den laufenden Lauf warten
        else if (op !== 'state' && op !== 'resume' && op !== 'hand' && op !== 'lim' && op !== 'mmode') { const p = bxRun(env, { wait: 20 }).catch(e => elogPush('server', 'Bot-Lauf nach Änderung: ' + (e && e.message || e), true)); if (ctx && ctx.waitUntil) ctx.waitUntil(p.then(() => elogFlush(env)).catch(() => null)); else ran = await p; } // Einstellung ist gespeichert → Antwort sofort, Lauf im Hintergrund
        tmk(op === 'kill' ? 'Bot-Lauf' : 'Speichern');
        const cfgN = ran ? ((await KV.get('bxcfg', 'json')) || cfg) : cfg;
        const { bx } = await bxLoad(KV); { const d = await bxDead(KV); bx.pos = bx.pos.filter(q => !(q.id != null && d[q.id])); } const out = { ok: true, inb: (bx.inb || []).slice(0, 100), botDay: bx.botDay != null ? bx.botDay : null, botDayHit: bx.botDay != null, acc: env.__live ? 'live' : 'demo', lim: env.__live ? liveLim(cfgN) : null, liveOn: env.__live ? liveOn(env) : null, key: !!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET), ran, kill: cfgN.kill || 0, bots: {}, pos: [], hist: bx.hist.slice(0, 100), err: bx.err.filter(e => !/HTTP 403/.test(e.m)).slice(0, 10), w: bx.w || null, via: BXVIA.eu, day: { eq0: bx.day && bx.day.d === bxDay(Date.now()) ? bx.day.eq0 : null, lim: bxLim(cfgN), lock: bxLocked(cfgN, Date.now()) ? cfgN.lock : null },
          conn: { okT: bx.okT || null, failT: bx.failT || null, failMsg: bx.failMsg || null, down: !!bx.failPushed, hb: ((await (env.__KV0 || env.WDESK).get('hb', 'json')) || {}).t || null }, calp: bx.calp || null, cal: calCfg(cfgN.cal),
          hand: bx.pos.filter(p => p.kind === 'hand').map(p => ({ id: p.id, mode: p.mode, sym: p.sym, code: p.code, label: p.label, base: p.base, dir: p.dir, type: p.type, filled: !!p.filled, entry: p.entry, sl: p.sl, tps: p.tps.map(t => ({ p: t.pb || t.p, pct: t.pct, hit: !!t.hit })), hits: p.hits || 0, qty: p.qtyNet || p.qty0b || p.qtyAsk, lev: p.levB || null, be: p.be, trail: p.trail, lastPx: p.lastPx || null, t0: p.t0, lcs: p.lcs || [], adds: p.adds || 0, addP: !!p.addP })) };
        Object.keys(bx.bots).forEach(id => { out.bots[id] = { ...bx.bots[id], rs: (bx.bots[id].rs || []).slice(-300), paused: bxPaused(bx, cfg, id) ? bx.bots[id].paused : null }; }); out.uStop = Object.values(cfg.bots || {}).filter(o => o.uStop).map(o => o.id);
        tmk('Speicher');
        if (out.key) {
          try {
            const wal = await bxCall(env, 'GET', '/v5/account/wallet-balance', { accountType: 'UNIFIED' }); const a = (wal.list || [])[0] || {}; out.equity = bxNum(a.totalEquity, null); out.avail = bxNum(a.totalAvailableBalance, null);
            const pl = await bxCall(env, 'GET', '/v5/position/list', { category: 'linear', settleCoin: 'USDT', limit: '200' }); const L = (pl.list || []).filter(x => bxNum(x.size, 0) > 0);
            out.positionsChecked = Array.isArray(pl.list) && !pl.nextPageCursor && pl.list.every(x => x && typeof x.size === 'string' && x.size.trim() && Number.isFinite(+x.size) && +x.size >= 0);
            out.pos = L.map(x => { const p = bx.pos.find(q => q.code === x.symbol && q.mode !== 'spot'); return { code: x.symbol, sym: p ? p.sym : x.symbol, bot: p ? p.bot : null, label: p ? p.label : x.symbol + ' (nicht aus der App)', hand: !!(p && p.kind === 'hand'), manual: !!(p && p.manual), id: p ? p.id : null, dir: x.side === 'Buy' ? 1 : -1, size: bxNum(x.size, 0), entry: bxNum(x.avgPrice, 0), mark: bxNum(x.markPrice, 0), sl: bxNum(x.stopLoss, 0) || null, upnl: bxNum(x.unrealisedPnl, 0), lev: bxNum(x.leverage, 0), tps: p ? p.tps.filter(t => !t.skip).map(t => t.pb || t.p) : [], hits: p ? p.hits || 0 : 0, wave: p ? p.wave : null, tf: p ? p.btf : null, lcs: p ? p.lcs || [] : [], strat: p ? p.strat || null : null }; });
          } catch (e) { out.bybitErr = e.message; }
          tmk('Bybit');
        }
        if (!env.__live) {
          const stop = await bxStop(env).catch(() => null);
          out.stopActive = stop ? stop.active : null;
          out.stopEpoch = stop ? stop.epoch : null;
          out.legacyPause = !!cfgN.kill && Object.values(cfgN.bots || {}).some(o => o.state === 'run' && !(o.resumeT > cfgN.kill));
          if (requested) {
            // Auch nach einer Annahme durch Bybit nicht behaupten, alles sei geschlossen.
            out.ok = !!(stop && stop.active && stop.epoch === requested.epoch && ran && !ran.err &&
              (!ran.skip || ran.skip === 'nobots') && !out.bybitErr && out.key && out.positionsChecked &&
              !bx.pos.some(p => p.kind !== 'hand') && !out.pos.some(p => !p.hand));
            if (b.statusV !== 1) return json(h, { error: 'check', msg: 'Not-Aus angefordert – Positionen bei Bybit prüfen und App aktualisieren' }, 409);
          }
        }
        bxSlow(env, ctx, op, T0, TM);
        return json(h, out);
      }

      // ---- ☁️ Server-Bots ----
      if (url.pathname === '/eng/run' && req.method === 'POST') { const b = await req.json().catch(() => ({})); return json(h, await engRun(env, { dry: b.dry !== false })); }
      if (url.pathname === '/eng') return json(h, (env.WDESK && await env.WDESK.get('eng', 'json')) || {});

      if (url.pathname === '/status')
        return json(h, { ok: true, version: VERSION, demo: !!(env.BYBIT_DEMO_KEY && env.BYBIT_DEMO_SECRET), live: !!(env.BYBIT_KEY && env.BYBIT_SECRET), colo: (req.cf && req.cf.colo) || null, eu: !!env.BYEU });

      if (url.pathname === '/bybit' && req.method === 'POST') {
        const b = await req.json().catch(() => ({}));
        const which = b.env === 'live' ? 'live' : 'demo';
        const method = b.method === 'POST' ? 'POST' : 'GET';
        const path = String(b.path || '');
        if (!ALLOW[`${method} ${path}`]) return json(h, { error: 'forbidden', msg: `Nicht erlaubt: ${method} ${path}` }, 403);
        const r = await bybit(env, which, method, path, b.params || {});
        return json(h, r.body, r.status);
      }
      return json(h, { error: 'notfound' }, 404);
    } catch (e) {
      return json(h, { error: 'server', msg: String(e && e.message || e) }, 500);
    }
  },
};
