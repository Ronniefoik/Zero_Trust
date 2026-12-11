'use strict';
// Host-local bridge for trusted JSONL files. Demo only: no durable offsets or remote TLS.
const fs=require('node:fs'),http=require('node:http');
const [file,secretFile,service]=process.argv.slice(2);
if(!file||!secretFile||!['application','api'].includes(service)){
  console.error('Użycie: node ship-jsonl.js <plik.jsonl> <plik-sekretu> <application|api>');process.exit(2);
}
const secret=fs.readFileSync(secretFile,'utf8').trim();if(secret.length<32)throw Error('Brak prawidłowego sekretu');
let offset=0,pending='',busy=false;
function send(e){return new Promise((resolve,reject)=>{
  const req=http.request({host:'127.0.0.1',port:Number(process.env.ZT_RECEIVER_PORT||19090),path:'/events',method:'POST',headers:{authorization:`Bearer ${secret}`,'content-type':'application/json'}},res=>{res.resume();res.on('end',()=>res.statusCode===202?resolve():reject(Error(`HTTP ${res.statusCode}`)));});
  req.on('error',reject);req.end(JSON.stringify({...e,service}));
});}
async function poll(){
  if(busy)return;busy=true;
  try{
    const stat=fs.statSync(file);if(stat.size<offset){offset=0;pending='';}if(stat.size===offset)return;
    const size=Math.min(stat.size-offset,1024*1024),buf=Buffer.alloc(size),fd=fs.openSync(file,'r');
    try{fs.readSync(fd,buf,0,size,offset);}finally{fs.closeSync(fd);}
    const lines=(pending+buf.toString('utf8')).split('\n'),remainder=lines.pop();
    for(const line of lines){if(!line.trim())continue;let e;try{e=JSON.parse(line);}catch{console.error('Pominięto niepoprawną linię JSON.');continue;}await send(e);}
    offset+=size;pending=remainder.slice(-16384);
  }catch(e){console.error('Nie wysłano partii:',e.code||e.message);}finally{busy=false;}
}
console.log('Przekazywanie JSONL do lokalnego kolektora; zatrzymaj Ctrl+C.');poll();setInterval(poll,2000);
