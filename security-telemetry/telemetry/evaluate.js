'use strict';
const fs=require('node:fs'),path=require('node:path');
const {Store}=require('./collector');
const cases=JSON.parse(fs.readFileSync(process.argv[2]||path.join(__dirname,'labeled-cases.json'),'utf8'));
let tp=0,fp=0,tn=0,fn=0;const results=[];
for(const c of cases){
  if(![0,1].includes(c.label)||!Array.isArray(c.events))throw Error('Niepoprawny przypadek');
  const store=new Store(':memory:');
  try{
    c.events.forEach((e,i)=>store.insert({timestamp:new Date(Date.UTC(2026,0,1,0,0,i)).toISOString(),service:'api',event_type:'request',source_ip:'192.0.2.10',...e}));
    const rules=store.list().map(a=>a.rule),detected=rules.length>0;
    if(c.label===1&&detected)tp++;else if(c.label===1)fn++;else if(detected)fp++;else tn++;
    results.push({id:c.id,label:c.label,detected,rules});
  }finally{store.close();}
}
const precision=tp+fp?tp/(tp+fp):0,recall=tp+fn?tp/(tp+fn):0,f1=precision+recall?2*precision*recall/(precision+recall):0;
console.log(JSON.stringify({dataset:path.basename(process.argv[2]||'labeled-cases.json'),unit:'przypadek',tp,fp,tn,fn,precision,recall,f1,false_alarms:fp,results},null,2));
