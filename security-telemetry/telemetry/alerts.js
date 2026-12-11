'use strict';
const {DatabaseSync}=require('node:sqlite');
const db=new DatabaseSync(process.env.ZT_DB||'/data/events.sqlite',{readOnly:true});
try{console.log(JSON.stringify(db.prepare('SELECT timestamp,rule,subject,description FROM alerts ORDER BY id DESC LIMIT 100').all(),null,2));}finally{db.close();}
