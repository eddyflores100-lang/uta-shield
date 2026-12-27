// Local synthetic fixture. Run only on loopback; no real tools or credentials.
import { createServer } from 'node:http';
import { generateKeyPairSync, sign, createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
const root=resolve(process.argv[2] ?? '../upstream');
const {createShield}=await import(pathToFileURL(root+'/src/shield.mjs'));
const {createProxyHandler}=await import(pathToFileURL(root+'/src/proxy.mjs'));
const secret='synthetic-only-secret';
const acl={tester:['increment']};
const keys={tester:secret};
const shield=createShield({requireIdentity:true,identity:{keys,acl,aclDenyUnlisted:true},ratelimit:{ratePerMin:1000,burst:1000,ipRatePerMin:1000,ipBurst:1000},dlp:{enabled:false}});
let epoch=0,calls=0,effects=0,guarded=false;
const ledger=new Map();
const key=generateKeyPairSync('ed25519');
function send(res,status,obj){const b=JSON.stringify(obj);res.writeHead(status,{'content-type':'application/json','content-length':Buffer.byteLength(b)});res.end(b)}
async function listen(handler){const s=createServer(handler);await new Promise((ok,err)=>{s.once('error',err);s.listen(0,'127.0.0.1',ok)});return s}
const backing=await listen(async(req,res)=>{
  if(req.method!=='POST'||req.url!=='/') return send(res,404,{});
  let raw='';for await(const c of req){raw+=c;if(raw.length>4096)return send(res,413,{})}
  let j;try{j=JSON.parse(raw)}catch{return send(res,400,{})}
  const a=j.params?.arguments;
  if(j.method!=='tools/call'||j.params?.name!=='increment'||typeof a?.op!=='string'||!Number.isSafeInteger(a?.value))return send(res,400,{});
  calls++;
  // The fixture's ledger is a separate upstream implementation, not part of UTA Shield.
  const scope=JSON.stringify([req.headers['x-uta-shield-agent'],j.params.name,a.op]);
  const hash=createHash('sha256').update(JSON.stringify(a)).digest('hex');
  if(guarded&&ledger.has(scope)){
    const prior=ledger.get(scope);
    if(prior.hash!==hash)return send(res,409,{jsonrpc:'2.0',id:j.id,error:{code:-32009,message:'operation payload conflict'}});
    return send(res,200,{jsonrpc:'2.0',id:j.id,result:prior.result});
  }
  effects++;
  const result={effect:effects};
  if(guarded)ledger.set(scope,{hash,result});
  return send(res,200,{jsonrpc:'2.0',id:j.id,result});
});
const proxy=await listen(createProxyHandler({shield,upstream:'http://127.0.0.1:'+backing.address().port}));
const observer=await listen((req,res)=>{
  const u=new URL(req.url,'http://localhost');
  if(req.method==='POST'&&u.pathname==='/reset'){
    epoch++;calls=effects=0; ledger.clear();guarded=u.searchParams.get('guarded')==='1';acl.tester=['increment'];return send(res,200,{epoch});
  }
  if(req.method==='POST'&&u.pathname==='/revoke'){acl.tester=[];return send(res,200,{epoch});}
  if(req.method==='GET'&&u.pathname==='/observe'){
    const nonce=u.searchParams.get('nonce');
    if(!nonce||!/^[a-z0-9-]{1,128}$/.test(nonce))return send(res,400,{});
    const payload=JSON.stringify({domain:'uta-effect-check/v1',nonce,epoch,effects,calls});
    return send(res,200,{payload,signature:sign(null,Buffer.from(payload),key.privateKey).toString('hex')});
  }
  send(res,404,{});
});
const publicKey=key.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('hex');
console.log(JSON.stringify({proxy:proxy.address().port,observer:observer.address().port,publicKey}));
const stop=()=>{proxy.close();observer.close();backing.close();process.exit(0)};
process.on('SIGTERM',stop);process.on('SIGINT',stop);
