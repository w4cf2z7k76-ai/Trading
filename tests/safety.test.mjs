// Offline: node --permission --allow-fs-read=. --test --test-isolation=none tests/safety.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
const read = file => readFileSync(new URL('../' + file, import.meta.url), 'utf8');
const html = read('index.html');
const part = (start, end) => {
  const a = html.indexOf(start), b = html.indexOf(end, a + 1);
  assert.ok(a >= 0 && b > a, start);
  return html.slice(a, b);
};
function memory(values) {
  const obj = { ...values };
  for (const [k, value] of Object.entries({ getItem: k => obj[k], setItem: (k,v) => {obj[k]=v;}, removeItem: k => {delete obj[k];} }))
    Object.defineProperty(obj, k, { value });
  return obj;
}
const filterCode = part('const BKX=', 'let bkPend=');
test('export keeps journal and screenshots but no login or server settings', async () => {
  let saved;
  const localStorage = memory({ wdesk_lvtok:'private', wdesk_live:'remote', wdesk_ac:'journal' });
  const ctx = {localStorage, shotAll:async()=>({a:1}), File, navigator:{canShare:()=>true,
    share:async ({files})=>{saved=files[0];}}, store(){},renderSet(){},toast(){}};
  await vm.runInNewContext(filterCode + part('async function bkExport()', "$('#bkFile').onchange") + 'bkExport()', ctx);
  const result = JSON.parse(await saved.text());
  assert.deepEqual(result.data,{wdesk_ac:'journal'});
  assert.deepEqual(result.shots,{a:1});
});

test('legacy restore cannot replace login, its server or unrelated storage', async () => {
  const localStorage = memory({ wdesk_lvtok:'here', wdesk_live:'here', unrelated:'here', wdesk_ac:'old' });
  const bkPend = {t:123,data:{wdesk_lvtok:'other',wdesk_live:'other',unrelated:'other',wdesk_ac:'new'}};
  await vm.runInNewContext(filterCode + part('async function bkApply()', "$('#bSet').onclick") + 'bkApply()',
    {localStorage,bkPend,shotClear:async()=>{},toast(){},setTimeout(){}});
  assert.deepEqual({...localStorage},{wdesk_lvtok:'here',wdesk_live:'here',unrelated:'here',wdesk_ac:'new',wdesk_lastbk:'123'});
});

async function clickKill(result) {
  const button = {}, notes=[];
  const ctx = { BX:{kT:Date.now()}, BXS:null, $:id=>id==='#bxKill'?button:{},
    lvApi:async()=>result, toast:s=>notes.push(s),out(){} };
  vm.runInNewContext(part("$('#bxKill').onclick=", 'out();if(lvTokOK()'),ctx);
  await button.onclick();
  return notes.at(-1);
}
test('kill never reports flat on error, busy, pending or legacy response', async () => {
  for(const ran of [{err:'offline'}, {skip:'busy'}, null, {pos:[]}]) {
    const note = await clickKill({ok:true,ran});
    assert.doesNotMatch(note,/geschlossen|freigegeben/);
    assert.match(note,/prüfen/);
  }
});

test('lost kill reply invalidates cached positions and stop until manual refresh succeeds',async()=>{
  const cached={t:Date.now(),key:true,stopActive:true,stopEpoch:5,positionsChecked:true,
    pos:[{label:'ALTE_POSITION',dir:1,size:2,entry:70,sl:60,upnl:1}]};
  const nodes={'#bxRef':{},'#bxKill':{},'#bxOut':{set textContent(v){this.innerHTML=v}}};
  const calls=[],notes=[];
  const ctx={BX:{kT:Date.now()},BXS:cached,OVG:cached,$:id=>nodes[id],lvTokOK:()=>true,
    bxLimR(){},srvStale:()=>false,ff:String,fmt:String,money:String,toast:s=>notes.push(s),
    lvApi:async path=>{
      calls.push(path);
      if(calls.length<3)throw Error('Zeitüberschreitung');
      return {key:true,stopActive:false,positionsChecked:true,pos:[{...cached.pos[0],label:'NEU'}]};
    }};
  vm.runInNewContext(part('function bxOutHTML()', 'function bxLimR()')+part('function bxBind()', '/* ---------- ☁️ Bots')+'bxBind()',ctx);
  const shown=()=>nodes['#bxOut'].innerHTML;
  assert.match(shown(),/ALTE_POSITION/);
  assert.match(shown(),/bxUnkill/);
  await nodes['#bxKill'].onclick();
  assert.match(notes.at(-1),/unbestätigt/);
  for(let i=0;i<2;i++) {
    assert.doesNotMatch(shown(),/ALTE_POSITION|bxUnkill|Keine offene|Not-Aus aktiv/);
    assert.match(shown(),/Not-Aus.*Positionen.*unklar/i);
    assert.equal(ctx.BXS,null);
    assert.equal(ctx.OVG,null);
    await nodes['#bxRef'].onclick();
  }
  assert.deepEqual(calls,['/bx/kill','/bx/state','/bx/state']);
  assert.match(shown(),/NEU/);
  assert.doesNotMatch(shown(),/ALTE_POSITION|bxUnkill|unklar/);
  assert.equal(ctx.BXS.stopActive,false);
});

for(const refresh of ['manual','automatic']) test('late '+refresh+' state from before lost kill cannot restore stale status',async()=>{
  const cached={t:Date.now(),acc:'demo',stopActive:false,positionsChecked:true,pos:[]};
  const nodes={'#bxRef':{},'#bxKill':{},'#bxOut':{set textContent(v){this.innerHTML=v}},'#mLive':{classList:{contains:()=>true}}};
  let finish;
  const ctx={BX:{kT:Date.now()},BXS:cached,OVG:cached,$:id=>nodes[id],lvTokOK:()=>true,
    bxLimR(){},bxOutHTML:()=>ctx.BXS?'ALTE_ANTWORT':'',toast(){},bxBusy:false,AC:{bots:[]},BYm:()=>true,
    isLvT:()=>false,bxMerge(){},S:{tab:'other'},lvApi:async path=>{
      if(path==='/bx/kill')throw Error('offline');
      return new Promise(resolve=>{finish=resolve});
    }};
  vm.runInNewContext(part('async function bxRefresh(', 'function bxAuto()')+part('function bxBind()', '/* ---------- ☁️ Bots')+'bxBind()',ctx);
  const pending=refresh==='manual'?nodes['#bxRef'].onclick():ctx.bxRefresh(true);
  await nodes['#bxKill'].onclick();
  finish({...cached});
  await pending;
  assert.match(nodes['#bxOut'].innerHTML,/unklar/);
  assert.equal(ctx.BXS,null);
});

for(const refresh of ['manual','automatic']) for(const [action,button,path,body] of [
  ['kill','#bxKill','/bx/kill',{statusV:1}],
  ['stop release','#bxUnkill','/bx/unkill',{stopEpoch:5}],
  ['day-only release','#bxUnlock','/bx/unkill',{dayOnly:true}]
]) test(`late ${refresh} state cannot overwrite successful ${action}`,async()=>{
  const cached={t:Date.now(),key:true,acc:'demo',stopActive:button!=='#bxKill',stopEpoch:5,
    day:{lock:body.dayOnly?{loss:4}:null},positionsChecked:true,pos:[]};
  const updated={...cached,ok:true,stopActive:button!=='#bxUnkill',stopEpoch:body.dayOnly?5:6,day:{lock:null}};
  const nodes={'#bxRef':{},'#bxKill':{},[button]:{},'#bxOut':{set textContent(v){this.innerHTML=v}},
    '#mLive':{classList:{contains:()=>true}}};
  let finish;
  const calls=[];
  const ctx={BX:{kT:Date.now(),uT:Date.now(),stateRev:7},BXS:cached,$:id=>nodes[id],lvTokOK:()=>true,
    bxLimR(){},srvStale:()=>false,confirm:()=>true,toast(){},bxBusy:false,AC:{bots:[]},BYm:()=>true,
    isLvT:()=>false,bxMerge(){},S:{tab:'other'},lvApi:async (url,data)=>{
      calls.push([url,structuredClone(data)]);
      if(url==='/bx/state')return new Promise(resolve=>{finish=resolve});
      return updated;
    }};
  vm.runInNewContext(part('async function bxRefresh(', 'function bxAuto()')+part('function bxOutHTML()', 'function bxLimR()')+
    part('function bxBind()', '/* ---------- ☁️ Bots')+'bxBind()',ctx);
  const before=nodes['#bxOut'].innerHTML;
  const pending=refresh==='manual'?nodes['#bxRef'].onclick():ctx.bxRefresh(true);
  await nodes[button].onclick({preventDefault(){}});
  assert.deepEqual(calls,[['/bx/state',{}],[path,body]]);
  const after=nodes['#bxOut'].innerHTML;
  assert.notEqual(after,before);
  assert.equal(ctx.BXS,updated);
  finish({...cached});
  await pending;
  assert.equal(nodes['#bxOut'].innerHTML,after);
  assert.equal(ctx.BXS,updated);
});

const source = read('worker.js').replace('export class BybitEU','class BybitEU').replace('export default {','const app = {');
function worker(overrides={}) {
  const ctx=vm.createContext({ Request, Response, URL, URLSearchParams, TextEncoder, TextDecoder,
    crypto, AbortSignal, setTimeout, clearTimeout, fetch:async()=>{throw Error('network forbidden');}, ...overrides });
  vm.runInContext(source,ctx,{filename:'worker.js'});
  return expr => vm.runInContext(expr,ctx);
}
function demo(store=new Map(),data={}) {
  const state={storage:{kv:{get:k=>store.get(k),put:(k,v)=>store.set(k,v)}}}, calls=[];
  const run=worker({state, calls,fetch:async(url,init)=>{calls.push(url);return new Response('{}');}});
  const obj=run('new BybitEU(state,{})'); obj.colo='test';
  const env={BYEU:{idFromName:s=>s,get:()=>({fetch:(url,init)=>obj.fetch(new Request(url,init))})},
    WDESK:{get:async k=>structuredClone(data[k]??null),put:async(k,v)=>{data[k]=JSON.parse(v);}},
    BYBIT_DEMO_KEY:true,BYBIT_DEMO_SECRET:true};
  return {run,env,calls,data,store};
}
const orderURL='https://api-demo.bybit.com/v5/order/create';
const botBody={method:'POST',body:JSON.stringify({orderLinkId:'wd123',orderType:'Market'})};
test('central Demo stop rejects an entry at dispatch, even after object restart; no direct fallback',async()=>{
  const {env,store}=demo();
  const stop=await (await env.BYEU.get().fetch('https://eu/bot-stop',{method:'POST',body:JSON.stringify({op:'kill'})})).json();
  const next=demo(store);
  await assert.rejects(next.run('bxFetch')({...next.env,__botEpoch:0},orderURL,botBody),/Not-Aus/);
  assert.equal(next.calls.length,0);
  assert.equal(stop.active,true);
});

async function route(d,op,body={}) {
  d.run('checkToken=async()=>true'); // no credentials; exercise the real post-auth router
  const req=new Request('https://offline.invalid/bx/'+op,{method:'POST',body:JSON.stringify(body)});
  const r=await d.run('app').fetch(req,d.env,{});
  return {status:r.status,...await r.json()};
}
test('kill is durable before bot run; busy response cannot report success',async()=>{
  const d=demo();
  d.run("bxRun=async()=>({skip:'busy'});bxCall=async()=>({list:[]})");
  const r=await route(d,'kill',{statusV:1});
  assert.equal(r.stopActive,true,JSON.stringify(r).slice(0,200));
  assert.equal(r.ok,false);
  assert.equal(r.stopEpoch,1);
  assert.equal(d.store.get('demo-stop').active,true);
  assert.equal((await route(d,'state')).stopActive,true);
  assert.doesNotMatch(await clickKill(r),/geschlossen/);
});

function simulatedRun(d) {
  d.run(`globalThis.trace=[];
    bxCall=async(e,m,p,b)=>{if(m==='POST')trace.push([p,b.symbol,b.reduceOnly]);
      if(p.endsWith('wallet-balance'))return {list:[{totalEquity:'200'}]};
      if(p.endsWith('position/list'))return {list:['A','B','C','D','H'].map(symbol=>({symbol,size:'1',side:'Buy'}))};
      return {list:[]};};
    calEv=async()=>[];bxPush=async()=>{};bxEstFix=async()=>{};bxManage=async(e,p)=>{trace.push('manage:'+p.code)};
    tfRun=async()=>trace.push('tf');mpRun=async()=>trace.push('mp');cpRun=async()=>trace.push('cp');`);
}
function running() {
  const bots={a:{state:'run',id:'a',type:'elliott',key:'bybit___A',tfs:[]}};
  const pos=['A','B','C','D','H'].map((code,i)=>({id:i+1,code,t0:Date.now()+10000,kind:i===4?'hand':'bot',
    strat:['elliott','mp','tf','cp','hand'][i],bot:'a',dir:1,mpCur:'BTC',filled:true,tps:[]}));
  const d=demo(new Map(),{bx:{pos},bxcfg:{bots},tfcfg:{on:true},mpcfg:{BTC:{on:true}},cpcfg:{on:true,wallets:['w']}});
  simulatedRun(d);
  return d;
}
test('kill run closes four bot types reduce-only, continues hand management, prevents re-entry',async()=>{
  const d=running();
  const r=await route(d,'kill',{statusV:1});
  const trace=d.run('trace');
  assert.deepEqual(Array.from(trace.filter(x=>x[0]==='/v5/order/create'&&x[2]===true),x=>x[1]).sort(),['A','B','C','D'],JSON.stringify({trace,r:r.ran}));
  assert.ok(trace.includes('manage:H'));
  assert.ok(!trace.some(x=>['mp','cp','tf'].includes(x)));
  assert.equal(r.ok,false);
});

test('only explicitly releasing this stop re-enables new runs, not old in-flight orders', async()=>{
  const d=demo();
  d.run("bxRun=async()=>({skip:'nobots'});bxCall=async()=>({list:[]})");
  const first=await route(d,'kill',{statusV:1});
  const second=await route(d,'kill',{statusV:1});
  await route(d,'unkill',{stopEpoch:first.stopEpoch});
  assert.equal((await route(d,'state')).stopActive,true);
  await route(d,'unkill',{});
  assert.equal((await route(d,'state')).stopActive,true);
  d.data.bxcfg={lock:{d:'today',loss:5}};
  const release=await route(d,'unkill',{stopEpoch:second.stopEpoch});
  assert.equal(release.stopActive,false);
  assert.equal(d.data.bxcfg.lock.loss,5);
  await assert.rejects(d.run('bxFetch')({...d.env,__botEpoch:0},orderURL,botBody),/Not-Aus/);
  await d.run('bxFetch')({...d.env,__botEpoch:release.stopEpoch},orderURL,botBody);
  assert.equal(d.calls.length,1);
});

function statusText(BXS) {
  return vm.runInNewContext(part('function bxOutHTML()', "return L.join('<br>')}")+"return L.join('<br>')} bxOutHTML()", {BXS,AC:{bots:[]},srvStale:()=>false});
}
test('no false empty account on unreadable positions; release shown without Elliott bots',()=>{
  const text=statusText({key:true,stopActive:true,stopEpoch:5,bybitErr:'offline',pos:[]});
  assert.doesNotMatch(text,/Keine offene Position/);
  assert.match(text,/bxUnkill/);
  assert.match(text,/prüfen/);
});

function amendment({live=true, order={}, config={}, quote='80', book={}, broker={}, enabled=true}={}) {
  const p={kind:'hand',type:'limit',mode:'fut',dir:1,code:'ABCUSDT',id:7,oid:'old',entry:70,
    sl:55,qty0b:1,levB:2,tick:0.1,step:0.01,tps:[],filled:false,...order};
  const d=demo(new Map(),{bx:{pos:[p]},bxcfg:config});
  const remote={orderId:p.oid,orderLinkId:'wh7',symbol:p.code,qty:String(p.mode==='spot'?p.qtyAsk:p.qty0b),cumExecQty:'0',orderStatus:p.type==='stop'?'Untriggered':'New',
    side:p.dir===1?'Buy':'Sell',orderType:p.type==='stop'?'Market':'Limit',stopLoss:String(p.sl),...broker};
  d.env.__live=live; d.env.LIVE_TRADING=enabled?'ja':'nein';
  d.run(`globalThis.sent=[];bxPush=async()=>{};bxCall=async(e,m,path,b)=>{
    if(m==='POST'){sent.push([path,b]);return {orderId:b.orderId||'new'}}
    if(path.endsWith('/tickers'))return {list:[${JSON.stringify({symbol:'ABCUSDT',lastPrice:quote,bid1Price:'79.9',ask1Price:'80',...book})}]};
    if(path.endsWith('/position/list'))return {list:[{symbol:'ABCUSDT',size:'0', leverage:'2'}]};
    if(path.endsWith('/order/realtime'))return {list:[${JSON.stringify(remote)}]};
    throw Error('unexpected '+path);
  }`);
  return {...d, sent:d.run('sent'), amend:(price,extra={})=>d.run('bxHand0')(d.env,{op:'amend',id:7,code:p.code,mode:p.mode,price,...extra})};
}
test('drag across the market never creates a second order, even in Demo',async()=>{
  for(const live of [true,false]) {
    const d=amendment({live});
    await assert.rejects(d.amend(83,{cross:true}),/Markt/);
    assert.equal(d.sent.length,0);
    assert.equal(d.data.bx.pos[0].oid,'old');
  }
});

test('live entry change is gated even when the caller omits cross',async()=>{
  const d=amendment({enabled:false});
  await assert.rejects(d.amend(73),/gesperrt/);
  assert.equal(d.sent.length,0);
});

test('live re-pricing requires matching pending identity, day clearance, position count, leverage, valid SL',async()=>{
  const day=worker()('bxDay(Date.now())');
  for(const [opts,extra,reason] of [
    [{config:{lock:{d:day,loss:3}}},{},/Tagesverlust/],
    [{order:{levB:6}},{},/Hebel/],
    [{order:{sl:73}},{},/Stop-Loss/],
    [{order:{dir:-1,sl:88}},{id:8},/Zuordnung/],
    [{order:{kind:'bot'}},{},/Zuordnung/],
    [{order:{type:'market'}},{},/Zuordnung/],
    [{order:{qty0b:0}},{qty:1},/Menge/]
  ]) {
    const d=amendment(opts);
    await assert.rejects(d.amend(73,extra),reason);
    assert.equal(d.sent.length,0);
  }
  const d=amendment({config:{lim:{pos:1}}});
  d.data.bx.pos.push({id:9,kind:'hand'});
  await assert.rejects(d.amend(73),/Positionen/);
});

test('current quote and rounded order price both count against live cap; no implicit crossing',async()=>{
  for(const [opts,px,reason] of [
    [{quote:'120'},73,/Positionswert/], [{quote:'abc'},73,/Kurs/], [{quote:''},73,/Kurs/],
    [{config:{lim:{usd:79}}},73,/Positionswert/],
    [{order:{type:'stop'}},100.09,/Positionswert/], [{order:{type:'stop'}},78,/Markt/],
    [{},79.99,/Markt/], [{order:{dir:-1,sl:99}},78,/Markt/],
    [{order:{mode:'spot',qtyAsk:2}},73,/Positionswert/], [{},'Infinity',/Preis/]
  ]) {
    const d=amendment(opts);
    await assert.rejects(d.amend(px,{cross:false,qty:0.01,lev:1}),reason);
    assert.equal(d.sent.length,0);
  }
});

for(const [label,order,book,price] of [
  ['buy at ask after rounding',{}, {bid1Price:'77',ask1Price:'78'},77.99],
  ['spot buy above ask',{mode:'spot',qtyAsk:1},{bid1Price:'77',ask1Price:'78'},79],
  ['sell at bid',{dir:-1,sl:99},{bid1Price:'82',ask1Price:'83'},82],
  ['sell below bid',{dir:-1,sl:99},{bid1Price:'82',ask1Price:'83'},81]
]) test('live limit rejects '+label+' even if last trade permits it',async()=>{
  const d=amendment({order,book});
  await assert.rejects(d.amend(price),/Markt/);
  assert.equal(d.sent.length,0);
});
test('live limit requires a matching, positive, finite, uncrossed book',async()=>{
  for(const book of [{symbol:'OTHER'},{ask1Price:undefined},{bid1Price:undefined},{bid1Price:'0'},
    {bid1Price:'-1'},{bid1Price:true},{ask1Price:'Infinity'},{bid1Price:'abc'},{bid1Price:'80'},{bid1Price:'81'}]) {
    const d=amendment({book});
    await assert.rejects(d.amend(73),/Kurs|Bid|Ask/);
    assert.equal(d.sent.length,0);
  }
});
test('live limit also counts the executable ask against the cap',async()=>{
  const d=amendment({book:{ask1Price:'101'}});
  await assert.rejects(d.amend(73),/Positionswert/);
  assert.equal(d.sent.length,0);
});
test('stop trigger still uses last trade without a book',async()=>{
  const d=amendment({order:{type:'stop'},book:{bid1Price:undefined,ask1Price:undefined}});
  assert.equal((await d.amend(88)).ok,true);
  assert.equal(d.sent[0][1].triggerPrice,'88.0');
});
test('live requires intact unfilled exchange order and matching protection',async()=>{
  for(const broker of [{orderId:'elsewhere'},{orderLinkId:'wrong'},{symbol:'OTHER'}, {side:'Sell'},
    {qty:'2'}, {cumExecQty:'0.1'}, {cumExecQty:''}, {stopLoss:'0'}, {orderStatus:'Filled'}, {orderType:'Market'}]) {
    const d=amendment({broker});
    await assert.rejects(d.amend(73),/Bybit/);
    assert.equal(d.sent.length,0);
  }
});

test('current leverage and position must still permit amendment', async()=>{
  const d=amendment();
  d.run(`const original=bxCall; bxCall=(e,m,path,b)=>path.endsWith('position/list')?
    {list:[{symbol:'ABCUSDT',size:'0',leverage:'15'}]}:original(e,m,path,b)`);
  await assert.rejects(d.amend(73),/Hebel/);
  assert.equal(d.sent.length,0);
});

for(const [label,order,price] of [['Long',{},72],['Short',{dir:-1,sl:99},85],['Spot',{mode:'spot',qtyAsk:1},71],['Stop',{type:'stop'},88]]) {
  test(label+': valid adjustment amends the original order once at cap, never creates',async()=>{
    const d=amendment({order,config:{lim:{pos:1,usd:Math.max(price,80)}}});
    const r=await d.amend(price);
    assert.equal(r.ok,true);
    assert.equal(d.sent.length,1);
    assert.equal(d.sent[0][0],'/v5/order/amend');
    assert.equal(d.sent[0][1].orderId,'old');
    assert.equal(+d.sent[0][1][order.type==='stop'?'triggerPrice':'price'],price);
  });
}
test('lost proxy acknowledgement must not replay an amendment',async()=>{
  const d=demo();
  d.env.BYEU.get=()=>({fetch:async()=>{throw Error('timeout')}});
  await assert.rejects(d.run('bxFetch')(d.env,'https://api.bybit.com/v5/order/amend',{method:'POST',body:'{}'}),/prüfen/);
  assert.equal(d.calls.length,0);
});

test('drag never paints a rejected price or offers undo for a failed amendment',async()=>{
  const x={id:7,code:'ABCUSDT',mode:'fut',entry:70};
  const ctx={isLvT:()=>false,ldCross:()=>false,bxAct:async()=>false,req(){},x};
  const result=await vm.runInNewContext(part('async function ldApply(', 'function ldUndo(')+
    "ldApply({c:{src:'bx',x},kind:'e'},73,false)",ctx);
  assert.equal(x.entry,70);
  assert.equal(result,false);
});

test('amend acknowledgement is not proof of changed entry when exchange still shows old price',async()=>{
  const d=amendment({broker:{price:'70'}});
  const r=await d.amend(73);
  assert.equal(d.sent.length,1);
  assert.equal(d.data.bx.pos[0].entry,70);
  assert.ok(r.warn?.length);
});

test('late price confirmation applies only to the same unfilled order',()=>{
  const d=amendment(), p=d.data.bx.pos[0],update=d.run('bxReadEntry');
  const msg={orderId:'old',orderLinkId:'wh7',symbol:p.code,orderStatus:'New',price:'72'};
  assert.equal(update(p,{...msg,orderId:'foreign'}),false);
  assert.equal(p.entry,70);
  assert.equal(update(p,msg),true);
  assert.equal(p.entry,72);
});
test('unknown stop state blocks new entries, does not liquidate or skip existing protection',async()=>{
  const d=running();delete d.env.BYEU;
  await d.run('bxRun0')(d.env);
  assert.deepEqual(Array.from(d.run('trace')).sort(),['manage:A','manage:B','manage:C','manage:D','manage:H']);
});
test('unblocked run still reaches strategy modules and normal demo dispatch', async()=>{
  const d=running();
  await d.run('bxRun0')(d.env);
  for(const s of ['tf','mp','cp'])assert.ok(d.run('trace').includes(s));
  await d.run('bxFetch')({...d.env,__botEpoch:0},orderURL,botBody);
  assert.equal(d.calls.length,1,JSON.stringify(d.calls));
});
test('kill with empty broker snapshot confirms only the pause, not closure',async()=>{
  const d=demo();
  d.run('bxCall=async()=>({list:[]})');
  const r=await route(d,'kill',{statusV:1});
  assert.equal(r.ok,true);
  assert.doesNotMatch(await clickKill(r),/geschlossen/);
  assert.match(await clickKill(r),/gesperrt/);
});

test('safety versions distinguish new backend and offline cache from previous app',()=>{
  assert.notEqual(worker()('VERSION'),'4.69');
  assert.doesNotMatch(read('sw.js'),/wellen-desk-v264'/);
});

function dailyBots() {
  const d=running(), now=Date.UTC(2025,0,10,12), day=d.run('bxDay')(now);
  d.run(`Date.now=()=>${now+500}`);
  const bots={}, map={};
  for(const [id,resumeT] of [['ready',20],['paused',20],['legacy',0]]) {
    bots[id]={id,state:'run',type:'elliott',key:'binance:'+id,tfs:['5m'],resumeT};
    map[id]=id;
  }
  d.data.bxcfg={bots,map,kill:10};
  d.data.bx={day:{d:day,eq0:220},bots:{paused:{paused:'Einzelpause',pausedT:30}},
    pos:d.data.bx.pos.map(p=>({...p,bot:'ready',t0:now-1000}))};
  d.run(`bxRun=async()=>({skip:'busy'});klines=async(code,tf)=>{if(tf==='1m')trace.push('scan:'+code);return {err:'offline'}}`);
  const scans=()=>Array.from(d.run('trace')).filter(x=>typeof x==='string'&&x.startsWith('scan:'));
  return {d,now,day,scans};
}
test('dayOnly leaves individual pauses, legacy kill and durable stop intact',async()=>{
  const {d,day,now}=dailyBots(), before=structuredClone(d.data.bxcfg.bots);
  const stop=await route(d,'kill',{statusV:1});
  d.data.bxcfg.lock={d:day,t:now,loss:4};
  const r=await route(d,'unkill',{dayOnly:true});
  assert.equal(r.status,200);
  assert.equal(d.data.bxcfg.lockSkip,day);
  assert.equal(d.data.bxcfg.lock,null);
  assert.equal(r.stopActive,true);
  assert.equal(r.stopEpoch,stop.stopEpoch);
  assert.equal(r.kill,10);
  assert.deepEqual(d.data.bxcfg.bots,before);
  assert.equal(r.bots.paused.paused,'Einzelpause');
  assert.equal(r.legacyPause,true);
});
test('dayOnly cannot release a user stop even with its epoch in the request',async()=>{
  const {d,day,now}=dailyBots();
  const stop=await route(d,'kill',{statusV:1});
  d.data.bxcfg.lock={d:day,t:now,loss:4};
  await route(d,'unkill',{dayOnly:true,stopEpoch:stop.stopEpoch});
  assert.equal(d.store.get('demo-stop').active,true);
});
test('legacy daily kill equal to lock timestamp no longer blocks eligible bots after dayOnly',async()=>{
  const {d,day,now,scans}=dailyBots();
  d.data.bxcfg.lock={d:day,t:now,loss:4};
  d.data.bxcfg.kill=now;
  delete d.data.bxcfg.bots.legacy;
  const r=await route(d,'unkill',{dayOnly:true});
  assert.equal(r.legacyPause,false);
  await d.run('bxRun0')(d.env,{now});
  assert.deepEqual(scans(),['scan:ready']);
  assert.equal(d.data.bxcfg.bots.ready.resumeT,20);
});
for(const release of ['dayOnly','midnight']) test('daily loss and '+release+' keep separate pauses and close requests',async()=>{
  const {d,now,scans}=dailyBots(), before=structuredClone(d.data.bxcfg.bots);
  await d.run('bxRun0')(d.env,{now});
  assert.equal(d.data.bxcfg.lock.t,now);
  assert.deepEqual(scans(),[]);
  const closed=()=>Array.from(d.run('trace').filter(x=>x[0]==='/v5/order/create'&&x[2]===true),x=>x[1]).sort();
  assert.deepEqual(closed(),['A','B','C','D']);
  assert.equal(d.data.bxcfg.kill,10);
  if(release==='dayOnly')await route(d,'unkill',{dayOnly:true});
  d.run('trace.length=0');
  await d.run('bxRun0')(d.env,{now:release==='dayOnly'?now:now+86400000});
  assert.equal(d.data.bxcfg.lock,null);
  assert.equal(d.data.bxcfg.kill,10);
  assert.deepEqual(d.data.bxcfg.bots,before);
  assert.deepEqual(scans(),['scan:ready']);
  assert.deepEqual(closed(),['A','B','C','D']);
});

test('stale release is a conflict, not a server fault; legacy release cannot bypass daily guard',async()=>{
  const d=demo();
  d.run("bxRun=async()=>({skip:'nobots'});bxCall=async()=>({list:[]})");
  await route(d,'kill',{statusV:1});
  const r=await route(d,'unkill',{stopEpoch:42});
  assert.equal(r.status,409);
  assert.equal(d.store.get('demo-stop').active,true);
  await route(d,'unkill',{stopEpoch:1});
  d.data.bxcfg={lock:{d:'today',loss:4},bots:{}};
  await route(d,'unkill',{legacy:true});
  assert.equal(d.data.bxcfg.lock?.loss,4);
});
