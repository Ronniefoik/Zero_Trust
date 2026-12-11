'use strict';
const http=require('node:http'), fs=require('node:fs'), path=require('node:path'), crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');

const ident=/^[a-zA-Z0-9_:@.\/-]{1,128}$/;
function safe(v){return typeof v==='string' && ident.test(v) && !/eyJ[a-zA-Z0-9_-]+\./.test(v) ? v : null;}
function normalize(raw,forced){
  if(!raw || typeof raw!=='object' || Array.isArray(raw)) throw Error('invalid event');
  const service=safe(forced || raw.service);
  if(!['idp','proxy','application','api'].includes(service)) throw Error('invalid service');
  const type=safe(raw.event_type || raw.event) || 'unknown';
  const time=Date.parse(raw.timestamp || ''), status=Number(raw.status_code);
  const endpoint=typeof raw.endpoint==='string' ? safe(raw.endpoint.split('?')[0]) : null;
  const agent=typeof raw.user_agent==='string' && raw.user_agent.length<=512 ? crypto.createHash('sha256').update(raw.user_agent).digest('hex') : null;
  return {timestamp:Number.isFinite(time)?new Date(time).toISOString():new Date().toISOString(),service,event_type:type,
    user_id:safe(raw.user_id || raw.actor || raw.principal),role:safe(raw.role),source_ip:safe(raw.source_ip),endpoint,
    status_code:Number.isInteger(status)&&status>=100&&status<=599?status:null,
    request_id:safe(raw.request_id),method:safe(raw.method),user_agent_hash:agent};
}
function parseIdp(line){
  let o; try{o=JSON.parse(line);}catch{return null;}
  if(typeof o.loggerName!=='string'||!o.loggerName.includes('org.keycloak.events')||typeof o.message!=='string') return null;
  const get=k=>{const m=o.message.match(new RegExp('(?:^|[, ]+)'+k+'="?([^", ]+)'));return m?m[1]:null;};
  const type=get('type'); if(!type)return null;
  return {timestamp:o.timestamp,event_type:type.toLowerCase(),user_id:get('userId'),source_ip:get('ipAddress')};
}
class Store{
  constructor(file){
    this.db=new DatabaseSync(file);
    this.db.exec(`PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,timestamp TEXT NOT NULL,service TEXT NOT NULL,event_type TEXT NOT NULL,user_id TEXT,role TEXT,source_ip TEXT,endpoint TEXT,status_code INTEGER,request_id TEXT,method TEXT,user_agent_hash TEXT);
      CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
      CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,timestamp TEXT NOT NULL,rule TEXT NOT NULL,subject TEXT NOT NULL,description TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS alerts_rule ON alerts(rule,subject,timestamp);`);
  }
  insert(raw,service){
    const e=normalize(raw,service);
    this.db.prepare('INSERT INTO events(timestamp,service,event_type,user_id,role,source_ip,endpoint,status_code,request_id,method,user_agent_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)').run(...Object.values(e));
    this.detect(e); return e;
  }
  alert(rule,subject,description,at){
    if(!subject)return;
    const cutoff=new Date(Date.parse(at)-10*60000).toISOString();
    if(!this.db.prepare('SELECT id FROM alerts WHERE rule=? AND subject=? AND timestamp>=? AND timestamp<=? LIMIT 1').get(rule,subject,cutoff,at))
      this.db.prepare('INSERT INTO alerts(timestamp,rule,subject,description) VALUES(?,?,?,?)').run(at,rule,subject,description);
  }
  detect(e){
    const cutoff=new Date(Date.parse(e.timestamp)-5*60000).toISOString();
    if(e.source_ip && (e.status_code===401||e.status_code===403||/login_(error|failed)/.test(e.event_type))){
      const n=this.db.prepare("SELECT count(*) n FROM events WHERE source_ip=? AND timestamp>=? AND timestamp<=? AND (status_code IN (401,403) OR event_type IN ('login_error','login_failed'))").get(e.source_ip,cutoff,e.timestamp).n;
      if(n>=3)this.alert('failure_burst',e.source_ip,`Co najmniej ${n} odmów lub błędnych logowań z jednego IP w ciągu 5 minut.`,e.timestamp);
    }
    if(e.user_id && /^(login|login_succeeded)$/.test(e.event_type)){
      const prior=this.db.prepare("SELECT source_ip,user_agent_hash FROM events WHERE user_id=? AND event_type IN ('login','login_succeeded') AND id<(SELECT max(id) FROM events) ORDER BY id DESC LIMIT 1").get(e.user_id);
      if(prior&&e.source_ip&&prior.source_ip&&e.source_ip!==prior.source_ip)this.alert('new_ip',e.user_id,'Logowanie z innego IP niż poprzednio.',e.timestamp);
      if(prior&&e.user_agent_hash&&prior.user_agent_hash&&e.user_agent_hash!==prior.user_agent_hash)this.alert('new_user_agent',e.user_id,'Logowanie z innym User-Agent niż poprzednio.',e.timestamp);
    }
    const admin=e.service==='api'&&e.user_id&&((e.endpoint&&/\/admin\//.test(e.endpoint)&&e.status_code>=200&&e.status_code<300)||e.event_type==='alert_acknowledged');
    if(admin){
      const n=this.db.prepare("SELECT count(*) n FROM events WHERE service='api' AND user_id=? AND timestamp>=? AND timestamp<=? AND ((method='GET' AND status_code BETWEEN 200 AND 299) OR event_type IN ('telemetry_read','alerts_read'))").get(e.user_id,cutoff,e.timestamp).n;
      if(!n)this.alert('unexpected_sequence',e.user_id,'Operacja uprzywilejowana bez wcześniejszego udanego odczytu API w 5 minut.',e.timestamp);
    }
  }
  list(){return this.db.prepare('SELECT timestamp,rule,subject,description FROM alerts ORDER BY id DESC LIMIT 100').all();}
  close(){this.db.close();}
}
function tail(file,handler){
  let offset=0,pending='',inode=null;
  return ()=>{try{
    const s=fs.statSync(file);if(inode!==s.ino||s.size<offset){offset=0;pending='';inode=s.ino;}
    if(s.size===offset)return;
    const fd=fs.openSync(file,'r'),size=Math.min(s.size-offset,1024*1024),buf=Buffer.alloc(size);
    try{fs.readSync(fd,buf,0,size,offset);}finally{fs.closeSync(fd);}offset+=size;
    const lines=(pending+buf.toString('utf8')).split('\n');pending=lines.pop().slice(-16384);
    for(const line of lines)try{handler(line);}catch{/* discard malformed input */}
  }catch(e){if(e.code!=='ENOENT')console.error('log read failed',e.code);}};
}
function start(){
  const secret=fs.readFileSync(process.env.ZT_INGEST_SECRET_FILE,'utf8').trim();if(secret.length<32)throw Error('ingest secret too short');
  const db=new Store(process.env.ZT_DB||'/data/events.sqlite'),dir=process.env.ZT_LOG_DIR||'/logs';
  const poll=[tail(path.join(dir,'proxy/access.jsonl'),s=>db.insert(JSON.parse(s),'proxy')),tail(path.join(dir,'idp/keycloak.log'),s=>{const e=parseIdp(s);if(e)db.insert(e,'idp');}),
    tail(path.join(dir,'api/api.jsonl'),s=>db.insert(JSON.parse(s),'api')),
    tail(path.join(dir,'application/application.jsonl'),s=>db.insert(JSON.parse(s),'application'))];
  setInterval(()=>poll.forEach(f=>f()),2000).unref();
  http.createServer((req,res)=>{
    res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');
    if(req.method==='GET'&&req.url==='/'){res.setHeader('Content-Type','text/html; charset=utf-8');return res.end('<h1>Zero Trust — demonstracja</h1><p>Strona zastępcza. Integracja aplikacji jest opisana w README.</p><a href="/oauth2/sign_out">Zakończ lokalną sesję</a>');}
    if(req.method!=='POST'||req.url!=='/events'){res.writeHead(404);return res.end();}
    const actual=Buffer.from((req.headers.authorization||'').replace(/^Bearer /,'')),expected=Buffer.from(secret);
    if(actual.length!==expected.length||!crypto.timingSafeEqual(actual,expected)){res.writeHead(401);return res.end();}
    let body='',tooLarge=false;req.on('data',chunk=>{if(body.length+chunk.length>16384)tooLarge=true;else if(!tooLarge)body+=chunk;});
    req.on('end',()=>{if(tooLarge){res.writeHead(413);return res.end();}try{const e=JSON.parse(body);if(!['application','api'].includes(e.service))throw Error();db.insert(e);res.writeHead(202);res.end();}catch{res.writeHead(400);res.end();}});
  }).listen(Number(process.env.ZT_PORT||8080),'0.0.0.0');
}
if(require.main===module)start();
module.exports={normalize,parseIdp,Store};
