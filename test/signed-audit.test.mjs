import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog, createProxyHandler, createShield, signBody, bodyDigest, verifyAuditRecord } from "../src/index.mjs";

const keys = generateKeyPairSync("ed25519");
const payload = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: {name: "lookup", arguments: { text: "fictional payload not in logs" }} });
function agentHeaders() {
  const ts = Date.now();
  return {"content-type":"application/json","x-agent-name":"test-agent","x-agent-timestamp":String(ts),"x-agent-signature":signBody("test-secret", "test-agent", ts, bodyDigest(payload))};
}
async function listen(fn, t) {
  const server = createServer(fn);
  await new Promise(resolve => server.listen(0,"127.0.0.1",resolve));
  t.after(async () => {server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
  return "http://127.0.0.1:" + server.address().port;
}
async function setup(t, partial={}) {
  let count = 0, lastId;
  const upstream = await listen((req,res) => {++count;lastId=req.headers["x-uta-request-id"];req.resume();res.end('{"ok":true}');},t);
  const shield=createShield({requireIdentity:true,identity:{keys:{"test-agent":"test-secret"}},audit:{signingKey:keys.privateKey,...partial},billing:{enabled:true}});
  const url=await listen(createProxyHandler({shield,upstream,adminToken:"test-only-admin-token"}),t);
  return {url,shield,state:()=>({count,lastId})};
}
test("offline verification rejects altered fields, wrong key and unsigned records", () => {
  const a=new AuditLog({signingKey:keys.privateKey});
  const row=a.log({verdict:"ALLOW_VERIFIED",metadata:{z:1,a:true}});
  assert.equal(verifyAuditRecord(row,keys.publicKey),true);
  assert.equal(verifyAuditRecord({...row,metadata:{a:true,z:1}},keys.publicKey),true);
  for (const mod of [{verdict:"REJECT_AUTH"},{seq:999},{algorithm:"none"},{stream_id:"other"},{signature:row.signature.slice(1)}])
    assert.equal(verifyAuditRecord({...row,...mod},keys.publicKey),false);
  assert.equal(verifyAuditRecord(row,generateKeyPairSync("ed25519").publicKey),false);
  assert.equal(verifyAuditRecord(new AuditLog().log({verdict:"ALLOW"}),keys.publicKey),false);
  row.metadata.z=123;
  assert.equal(verifyAuditRecord(a.last()[0],keys.publicKey),true);
});
test("real HTTP signs allowed and blocked decisions and correlates request IDs", async t => {
  const {url,shield,state}=await setup(t);
  const yes=await fetch(url,{method:"POST",headers:agentHeaders(),body:payload});
  assert.equal(yes.status,200); await yes.text();
  const id=yes.headers.get("x-uta-request-id");
  assert.equal(id,state().lastId);
  const no=await fetch(url,{method:"POST",headers:{"x-uta-request-id":"fake-id"},body:payload});
  assert.equal(no.status,401); await no.text();
  const noId=no.headers.get("x-uta-request-id");
  assert.notEqual(noId,"fake-id");
  assert.notEqual(noId,id);
  assert.equal(state().count,1);
  const admin=await fetch(url+"/audit",{headers:{"x-uta-admin":"test-only-admin-token"}});
  const records=await admin.json();
  assert.ok(records.every(r=>verifyAuditRecord(r,keys.publicKey)));
  assert.deepEqual(records.filter(r=>r.request_id===id).map(r=>r.verdict),["ALLOW_VERIFIED","OUT_OK"]);
  assert.deepEqual(records.filter(r=>r.request_id===noId).map(r=>r.verdict),["REJECT_ANON"]);
  assert.doesNotMatch(JSON.stringify(records),/fictional payload not in logs|test-secret|test-only-admin-token/);
  assert.equal((await fetch(url+"/audit")).status,401);
  assert.equal(shield.billing.statement("test-agent").calls,1);
});
test("signed file preserves records; failure blocks dispatch and does not meter the request", async t => {
  const dir=mkdtempSync(join(tmpdir(),"uta-audit-"));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const file=join(dir,"audit.jsonl");
  const {url,shield,state}=await setup(t,{file});
  const yes=await fetch(url,{method:"POST",headers:agentHeaders(),body:payload});await yes.text();
  assert.equal(yes.status,200);
  const rows=readFileSync(file,"utf8").trim().split("\n").map(JSON.parse);
  assert.deepEqual(rows.map(x=>x.verdict),["ALLOW_VERIFIED","OUT_OK"]);
  assert.ok(rows.every(r=>verifyAuditRecord(r,keys.publicKey)));
  renameSync(file,join(dir,"previous.jsonl"));mkdirSync(file);
  const no=await fetch(url,{method:"POST",headers:agentHeaders(),body:payload});
  assert.equal(no.status,503);assert.match(await no.text(),/audit unavailable/);
  assert.equal(state().count,1);
  assert.equal(shield.billing.statement("test-agent").calls,1);
});
test("rejects a non-Ed25519 signing key and a non-private signed log", () => {
  assert.throws(()=>new AuditLog({signingKey:generateKeyPairSync("ec",{namedCurve:"P-256"}).privateKey}),/Ed25519/);
  const dir=mkdtempSync(join(tmpdir(),"uta-audit-"));
  try{const file=join(dir,"audit.jsonl");writeFileSync(file,"");chmodSync(file,0o644);
    assert.throws(()=>new AuditLog({file,signingKey:keys.privateKey}),/private regular file/);
  }finally{rmSync(dir,{recursive:true,force:true});}
});

test("installed CLI path writes verifiable JSONL and keeps /audit private by default", async t => {
  const {spawn}=await import("node:child_process");
  const {fileURLToPath}=await import("node:url");
  const dir=mkdtempSync(join(tmpdir(),"uta-audit-cli-"));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const key=join(dir,"audit.pem"), agents=join(dir,"agents.json"), file=join(dir,"audit.jsonl");
  writeFileSync(key,keys.privateKey.export({type:"pkcs8",format:"pem"}),{mode:0o600});
  writeFileSync(agents,JSON.stringify({"test-agent":"test-secret"}),{mode:0o600});
  const upstream=await listen((req,res)=>{req.resume();res.end("{}");},t);
  const child=spawn(process.execPath,[fileURLToPath(new URL("../bin/cli.mjs",import.meta.url)),"wrap","--port","0","--upstream",upstream,"--keys-file",agents,"--audit-signing-key-file",key,"--audit-file",file],{stdio:["ignore","ignore","pipe"],env:{...process.env,UTA_SHIELD_ADMIN:""}});
  t.after(()=>child.kill());
  const proxy=await new Promise((resolve,reject)=>{
    let buf=""; child.on("error",reject); child.once("exit",()=>reject(new Error("CLI exited before listening")));
    child.stderr.on("data",data=>{buf+=data;const m=buf.match(/proxy\s+http:\/\/localhost:(\d+)/);if(m)resolve("http://127.0.0.1:"+m[1]);});
  });
  const allowed=await fetch(proxy,{method:"POST",headers:agentHeaders(),body:payload}); assert.equal(allowed.status,200);await allowed.text();
  const rejected=await fetch(proxy,{method:"POST",body:payload}); assert.equal(rejected.status,401);await rejected.text();
  const admin=await fetch(proxy+"/audit"); assert.equal(admin.status,404);await admin.text();
  const rows=readFileSync(file,"utf8").trim().split("\n").map(JSON.parse);
  assert.ok(rows.some(r=>r.verdict==="REJECT_ANON"));
  assert.ok(rows.every(r=>verifyAuditRecord(r,keys.publicKey)));
});
