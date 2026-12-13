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
    user_id:safe(raw.user_id || raw.actor || raw.principal)==='null'?null:safe(raw.user_id || raw.actor || raw.principal),role:safe(raw.role),source_ip:safe(raw.source_ip),endpoint,
    status_code:Number.isInteger(status)&&status>=100&&status<=599?status:null,
    request_id:safe(raw.request_id),method:safe(raw.method),user_agent_hash:agent,timestamp_valid:Number.isFinite(time)?1:0};
}
function parseIdp(line){
  let o; try{o=JSON.parse(line);}catch{return null;}
  if(typeof o.loggerName!=='string'||!o.loggerName.includes('org.keycloak.events')||typeof o.message!=='string') return null;
  const get=k=>{const m=o.message.match(new RegExp('(?:^|[, ]+)'+k+'="?([^", ]+)'));return m?m[1]:null;};
  const type=get('type'); if(!type)return null;
  const rawId=get('userId'), username=get('username');
  const user=rawId&&rawId!=='null'?rawId:(username&&username!=='null'?'login:'+crypto.createHash('sha256').update(username).digest('hex'):null);
  return {timestamp:o.timestamp,event_type:type.toLowerCase(),user_id:user,source_ip:get('ipAddress')};
}
class Store{
  constructor(file){
    this.db=new DatabaseSync(file);
    const hadOffsets=!!this.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='file_offsets'").get();
    const hadEvents=!!this.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='events'").get();
    const legacyRows=hadEvents?this.db.prepare('SELECT count(*) n FROM events').get().n:0;
    this.db.exec(`PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,timestamp TEXT NOT NULL,service TEXT NOT NULL,event_type TEXT NOT NULL,user_id TEXT,role TEXT,source_ip TEXT,endpoint TEXT,status_code INTEGER,request_id TEXT,method TEXT,user_agent_hash TEXT,timestamp_valid INTEGER NOT NULL DEFAULT 1);
      CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
      CREATE INDEX IF NOT EXISTS events_login_window ON events(service,source_ip,timestamp);
      CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS file_offsets(path TEXT PRIMARY KEY,identity TEXT NOT NULL,offset INTEGER NOT NULL,anchor TEXT NOT NULL,discarding INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,timestamp TEXT NOT NULL,rule TEXT NOT NULL,subject TEXT NOT NULL,description TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS alerts_rule ON alerts(rule,subject,timestamp);`);
    if(!this.db.prepare('PRAGMA table_info(events)').all().some(column=>column.name==='timestamp_valid'))this.db.exec('ALTER TABLE events ADD COLUMN timestamp_valid INTEGER NOT NULL DEFAULT 1');
    if(!hadOffsets&&legacyRows)this.db.prepare("INSERT OR IGNORE INTO metadata(key,value) VALUES('cursor_migration_required','1')").run();
    this.db.prepare("INSERT OR IGNORE INTO metadata(key,value) VALUES('instance_id',?)").run(crypto.randomUUID());
  }
  insert(raw,service){
    const e=normalize(raw,service);
    this.db.prepare('INSERT INTO events(timestamp,service,event_type,user_id,role,source_ip,endpoint,status_code,request_id,method,user_agent_hash,timestamp_valid) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(
      e.timestamp,e.service,e.event_type,e.user_id,e.role,e.source_ip,e.endpoint,e.status_code,e.request_id,e.method,e.user_agent_hash,e.timestamp_valid);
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
// Commit complete lines and their byte cursor together. A partial UTF-8/JSON line
// remains in the source file until completed; no unbounded in-memory buffer.
function tail(file,parser,store,service){
  return ()=>{
    let fd;
    try{
      fd=fs.openSync(file,'r');
      const stat=fs.fstatSync(fd),identity=`${stat.dev}:${stat.ino}:${stat.birthtimeMs}`;
      const saved=store.db.prepare('SELECT * FROM file_offsets WHERE path=?').get(file);
      const anchorAt=offset=>{
        const bytes=Buffer.alloc(Math.min(64,offset));
        fs.readSync(fd,bytes,0,bytes.length,offset-bytes.length);
        return crypto.createHash('sha256').update(bytes).digest('hex');
      };
      let offset=saved&&saved.identity===identity&&saved.offset<=stat.size?saved.offset:0;
      let discarding=offset&&saved?saved.discarding:0;
      if(offset&&anchorAt(offset)!==saved.anchor){offset=0;discarding=0;}
      if(stat.size===offset)return;
      const buffer=Buffer.alloc(Math.min(stat.size-offset,1024*1024));
      const count=fs.readSync(fd,buffer,0,buffer.length,offset);
      let position=0;
      store.db.exec('BEGIN IMMEDIATE');
      try{
        while(position<count){
          const end=buffer.indexOf(10,position);
          if(end<0){
            if(count-position>16384||discarding){position=count;discarding=1;}
            break;
          }
          if(!discarding&&end-position<=16384){
            let event=null;
            // Bad source records are skipped; database failures must roll back.
            try{const parsed=parser(buffer.subarray(position,end).toString('utf8'));if(parsed){normalize(parsed,service);event=parsed;}}catch{}
            if(event)store.insert(event,service);
          }
          discarding=0;position=end+1;
        }
        offset+=position;
        store.db.prepare('INSERT INTO file_offsets(path,identity,offset,anchor,discarding) VALUES(?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET identity=excluded.identity,offset=excluded.offset,anchor=excluded.anchor,discarding=excluded.discarding').run(file,identity,offset,anchorAt(offset),discarding);
        store.db.exec('COMMIT');
      }catch(error){store.db.exec('ROLLBACK');throw error;}
    }catch(error){if(error.code!=='ENOENT')console.error('log read failed',error.code||'unknown');}
    finally{if(fd!==undefined)fs.closeSync(fd);}
  };
}
function start(){
  const secret=fs.readFileSync(process.env.ZT_INGEST_SECRET_FILE,'utf8').trim();if(secret.length<32)throw Error('ingest secret too short');
  const db=new Store(process.env.ZT_DB||'/data/events.sqlite'),dir=process.env.ZT_LOG_DIR||'/logs';
  const files=['proxy/access.jsonl','idp/keycloak.log','api/api.jsonl','application/application.jsonl'];
  if(process.argv.includes('--baseline-cursors')){
    db.db.exec('BEGIN IMMEDIATE');
    try{
      for(const name of files){
        const file=path.join(dir,name);if(!fs.existsSync(file))continue;
        const fd=fs.openSync(file,'r');
        try{
          const stat=fs.fstatSync(fd),bytes=Buffer.alloc(Math.min(64,stat.size));
          fs.readSync(fd,bytes,0,bytes.length,stat.size-bytes.length);
          const anchor=crypto.createHash('sha256').update(bytes).digest('hex');
          // This administrative cutover intentionally starts after existing source bytes.
          const discarding=stat.size>0&&bytes[bytes.length-1]!==10?1:0;
          db.db.prepare('INSERT OR REPLACE INTO file_offsets(path,identity,offset,anchor,discarding) VALUES(?,?,?,?,?)').run(file,`${stat.dev}:${stat.ino}:${stat.birthtimeMs}`,stat.size,anchor,discarding);
        }finally{fs.closeSync(fd);}
      }
      db.db.prepare("DELETE FROM metadata WHERE key='cursor_migration_required'").run();
      db.db.exec('COMMIT');
    }catch(error){db.db.exec('ROLLBACK');throw error;}
    db.close();console.log('Cursor baseline saved; existing source bytes will not be replayed.');return;
  }
  if(db.db.prepare("SELECT value FROM metadata WHERE key='cursor_migration_required'").get()){
    db.close();throw Error('CURSOR_MIGRATION_REQUIRED: stop producers and run --baseline-cursors; see README');
  }
  const poll=[tail(path.join(dir,'proxy/access.jsonl'),JSON.parse,db,'proxy'),
    tail(path.join(dir,'idp/keycloak.log'),parseIdp,db,'idp'),
    tail(path.join(dir,'api/api.jsonl'),JSON.parse,db,'api'),
    tail(path.join(dir,'application/application.jsonl'),JSON.parse,db,'application')];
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
module.exports={normalize,parseIdp,Store,tail};
