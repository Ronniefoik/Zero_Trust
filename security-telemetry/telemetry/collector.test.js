'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{spawn}=require('node:child_process');
const {DatabaseSync}=require('node:sqlite');
const {normalize,parseIdp,Store}=require('./collector');
test('minimalizacja, usunięcie query i hash User-Agent',()=>{
  const e=normalize({service:'api',event_type:'request',endpoint:'/api/data?password=secret',password:'secret',token:'eyJabc.def.ghi',user_agent:'test agent'});
  assert.equal(e.endpoint,'/api/data');assert.ok(!JSON.stringify(e).includes('secret'));assert.ok(!JSON.stringify(e).includes('eyJabc'));assert.equal(e.user_agent_hash.length,64);
});
test('parser zdarzeń Keycloak odrzuca pełną wiadomość',()=>{
  const e=parseIdp(JSON.stringify({loggerName:'org.keycloak.events',timestamp:'2026-01-01T00:00:00Z',message:'type="LOGIN_ERROR", realmId="x", userId="abc", ipAddress="192.0.2.1", error="invalid_user_credentials"'}));
  assert.equal(e.event_type,'login_error');assert.equal(e.source_ip,'192.0.2.1');assert.equal(e.user_id,'abc');assert.equal(e.message,undefined);
});
test('serie odmów, IP, User-Agent i kolejność generują alerty',()=>{
  const s=new Store(':memory:');try{
    for(let i=0;i<4;i++)s.insert({service:'idp',event_type:'login_error',source_ip:'192.0.2.1'});
    s.insert({service:'application',event_type:'login',user_id:'u1',source_ip:'192.0.2.1',user_agent:'one'});
    s.insert({service:'application',event_type:'login',user_id:'u1',source_ip:'192.0.2.2',user_agent:'two'});
    s.insert({service:'api',event_type:'request',user_id:'u1',endpoint:'/api/admin/action',method:'POST',status_code:200});
    const rules=s.list().map(a=>a.rule);for(const rule of ['failure_burst','new_ip','new_user_agent','unexpected_sequence'])assert.ok(rules.includes(rule),rule);
    assert.equal(rules.filter(x=>x==='failure_burst').length,1);
  }finally{s.close();}
});
test('prawidłowa kolejność GET i akcja admina',()=>{
  const s=new Store(':memory:');try{
    s.insert({service:'api',event_type:'request',user_id:'u2',endpoint:'/api/data',method:'GET',status_code:200});
    s.insert({service:'api',event_type:'request',user_id:'u2',endpoint:'/api/admin/action',method:'POST',status_code:200});assert.equal(s.list().length,0);
  }finally{s.close();}
});
test('HTTP wymaga sekretu i przyjmuje wyłącznie określone usługi',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'zt-test-')),secret='x'.repeat(48);fs.writeFileSync(path.join(dir,'secret'),secret);
  const child=spawn(process.execPath,[path.join(__dirname,'collector.js')],{env:{...process.env,ZT_PORT:'19189',ZT_DB:path.join(dir,'events.sqlite'),ZT_LOG_DIR:dir,ZT_INGEST_SECRET_FILE:path.join(dir,'secret')},stdio:'ignore'});
  try{
    let response;for(let i=0;i<50;i++){try{response=await fetch('http://127.0.0.1:19189/events',{method:'POST',body:'{}'});break;}catch{await new Promise(r=>setTimeout(r,50));}}
    assert.ok(response,'collector did not start');assert.equal(response.status,401);
    response=await fetch('http://127.0.0.1:19189/events',{method:'POST',headers:{authorization:`Bearer ${secret}`},body:JSON.stringify({service:'api',event_type:'request',status_code:401})});assert.equal(response.status,202);
    response=await fetch('http://127.0.0.1:19189/events',{method:'POST',headers:{authorization:`Bearer ${secret}`},body:JSON.stringify({service:'idp',event_type:'login'})});assert.equal(response.status,400);
  }finally{child.kill();await new Promise(resolve=>child.once('exit',resolve));fs.rmSync(dir,{recursive:true,force:true});}
});
test('zbiera przykładowe dane czterech źródeł i usuwa pola spoza schematu',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'zt-sources-')),secret='s'.repeat(48),secretFile=path.join(dir,'secret'),dbFile=path.join(dir,'events.sqlite');
  fs.writeFileSync(secretFile,secret);fs.mkdirSync(path.join(dir,'logs','proxy'),{recursive:true});fs.mkdirSync(path.join(dir,'logs','idp'),{recursive:true});
  fs.writeFileSync(path.join(dir,'logs','proxy','access.jsonl'),JSON.stringify({service:'proxy',event_type:'http_request',status_code:401,source_ip:'192.0.2.1',request_id:'req1'})+'\n');
  fs.writeFileSync(path.join(dir,'logs','idp','keycloak.log'),JSON.stringify({loggerName:'org.keycloak.events',message:'type="LOGIN_ERROR", userId="user1", ipAddress="192.0.2.2"'})+'\n');
  const api=path.join(dir,'api.jsonl'),app=path.join(dir,'app.jsonl');
  fs.writeFileSync(api,JSON.stringify({event:'telemetry_read',actor:'user1',source_ip:'192.0.2.2',password:'dummy-secret'})+'\n');
  fs.writeFileSync(app,JSON.stringify({event_type:'login',user_id:'user1',endpoint:'/x?token=secret'})+'\n');
  const child=spawn(process.execPath,[path.join(__dirname,'collector.js')],{env:{...process.env,ZT_PORT:'19190',ZT_DB:dbFile,ZT_LOG_DIR:path.join(dir,'logs'),ZT_INGEST_SECRET_FILE:secretFile},stdio:'ignore'});
  const workers=[];
  try{
    let up=false;for(let i=0;i<60;i++){try{await fetch('http://127.0.0.1:19190/');up=true;break;}catch{await new Promise(r=>setTimeout(r,50));}}assert.ok(up,'collector did not start');
    for(const [file,service] of [[api,'api'],[app,'application']])workers.push(spawn(process.execPath,[path.join(__dirname,'ship-jsonl.js'),file,secretFile,service],{env:{...process.env,ZT_RECEIVER_PORT:'19190'},stdio:'ignore'}));
    let rows=[];
    for(let i=0;i<70;i++){
      try{const db=new DatabaseSync(dbFile,{readOnly:true});try{rows=db.prepare('SELECT service,event_type,user_id,endpoint FROM events').all();}finally{db.close();}}catch{}
      if(new Set(rows.map(r=>r.service)).size===4)break;await new Promise(r=>setTimeout(r,100));
    }
    assert.deepEqual([...new Set(rows.map(r=>r.service))].sort(),['api','application','idp','proxy']);
    assert.equal(rows.find(r=>r.service==='api').user_id,'user1');
    assert.equal(rows.find(r=>r.service==='application').endpoint,'/x');
    assert.ok(!JSON.stringify(rows).includes('secret'));
  }finally{
    for(const p of [child,...workers])if(p.exitCode===null&&p.signalCode===null){const exited=new Promise(r=>p.once('exit',r));p.kill();await exited;}
    fs.rmSync(dir,{recursive:true,force:true});
  }
});

test('collects mounted API and BFF JSONL files without HTTP bridges',async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'zt-mounted-')),dbFile=path.join(dir,'events.sqlite');
  fs.writeFileSync(path.join(dir,'secret'),'s'.repeat(48));
  for(const [service,file] of [['api','api.jsonl'],['application','application.jsonl']]){
    fs.mkdirSync(path.join(dir,service));
    const events=Array.from({length:3},()=>({service,event_type:'authentication_failed',source_ip:'192.0.2.99',status_code:401,request_id:'a'.repeat(32),peer_ip:'internal-peer',token:'must-not-persist'}));
    fs.writeFileSync(path.join(dir,service,file),events.map(e=>JSON.stringify(e)).join('\n')+'\n');
  }
  const child=spawn(process.execPath,[path.join(__dirname,'collector.js')],{env:{...process.env,ZT_PORT:'19191',ZT_DB:dbFile,ZT_LOG_DIR:dir,ZT_INGEST_SECRET_FILE:path.join(dir,'secret')},stdio:'ignore'});
  try{
    let rows=[],alerts=[];
    for(let i=0;i<70;i++){
      try{const db=new DatabaseSync(dbFile,{readOnly:true});try{rows=db.prepare('SELECT * FROM events').all();alerts=db.prepare('SELECT rule FROM alerts').all();}finally{db.close();}}catch{}
      if(rows.length===6)break;await new Promise(r=>setTimeout(r,100));
    }
    assert.equal(rows.length,6);
    assert.deepEqual([...new Set(rows.map(r=>r.service))].sort(),['api','application']);
    assert.ok(alerts.some(a=>a.rule==='failure_burst'));
    assert.ok(!JSON.stringify(rows).includes('must-not-persist'));
    assert.ok(!JSON.stringify(rows).includes('internal-peer'));
  }finally{
    if(child.exitCode===null&&child.signalCode===null){const exited=new Promise(r=>child.once('exit',r));child.kill();await exited;}
    fs.rmSync(dir,{recursive:true,force:true});
  }
});
