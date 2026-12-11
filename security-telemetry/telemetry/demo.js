'use strict';
const http=require('node:http'),fs=require('node:fs');
const secret=fs.readFileSync(process.env.ZT_INGEST_SECRET_FILE,'utf8').trim();
const events=[...Array.from({length:3},()=>({service:'api',event_type:'request',source_ip:'192.0.2.25',status_code:401,endpoint:'/api/data'})),
  {service:'application',event_type:'login',user_id:'demo-user',source_ip:'192.0.2.26',user_agent:'Demo browser A'},
  {service:'application',event_type:'login',user_id:'demo-user',source_ip:'192.0.2.27',user_agent:'Demo browser B'},
  {service:'api',event_type:'request',user_id:'demo-user',source_ip:'192.0.2.27',endpoint:'/api/admin/action',method:'POST',status_code:200}];
function send(event){return new Promise((resolve,reject)=>{const req=http.request({host:'127.0.0.1',port:8080,path:'/events',method:'POST',headers:{authorization:`Bearer ${secret}`,'content-type':'application/json'}},res=>{res.resume();res.on('end',()=>res.statusCode===202?resolve():reject(Error(`HTTP ${res.statusCode}`)));});req.on('error',reject);req.end(JSON.stringify(event));});}
(async()=>{for(const event of events)await send(event);console.log('Wysłano przykładowe zdarzenia.');})().catch(err=>{console.error(err.message);process.exitCode=1;});
