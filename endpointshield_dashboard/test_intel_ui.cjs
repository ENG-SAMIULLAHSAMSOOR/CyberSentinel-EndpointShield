const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const els=new Map(),storage=new Map();
function element(id){if(!els.has(id))els.set(id,{value:["note","search"].includes(id)?"":"all",innerHTML:"",textContent:"",querySelectorAll:()=>[]});return els.get(id);}
let status=200;
const ctx=vm.createContext({document:{getElementById:element},location:{hash:"#token=test",pathname:"/intel",search:""},history:{replaceState(){}},URLSearchParams,sessionStorage:{setItem:(k,v)=>storage.set(k,v),getItem:k=>storage.get(k),removeItem:k=>storage.delete(k)},console,fetch:async()=>({ok:status===200,status,json:async()=>({source:"endpoint_intelligence_correlation",host:"TEST",feed:{status:"not_configured",reason:"No feed",digest:null},indicators:[],matches:[],coverage:{network_available:true,network_sampled:10,timeline_records:0},omitted:0,total_matches:0})})});
const run=s=>vm.runInContext(s,ctx);
(async()=>{
 run(fs.readFileSync("intel.js","utf8"));
 assert.equal(run("indicators().length"),4);assert.equal(run("matches().length"),2);
 assert.match(element("matrix").innerHTML,/NO DNS OBSERVABILITY/);
 element("pin").onclick();element("pin").onclick();assert.equal(run("pins.length"),1);
 run("typeFilter='sha256';render()");assert.equal(run("filteredMatches().length"),1);
 run("indicatorFilter='D2';render()");assert.match(element("brief").innerHTML,/Illustrative fingerprint/);
 element("reset").onclick();element("state").value="expired";element("state").onchange();assert.equal(run("filteredIndicators().length"),1);assert.equal(run("filteredMatches().length"),0);
 element("reset").onclick();element("search").value="example.invalid";element("search").oninput();assert.equal(run("filteredIndicators().length"),1);assert.equal(run("filteredMatches().length"),0);
 element("mode").onclick();await new Promise(r=>setImmediate(r));assert.equal(run("live"),true);assert.equal(run("indicators().length"),0);assert.equal(run("pins.length"),0);assert.match(element("status").textContent,/No local feed/);
 status=401;await run("collect()");assert.match(element("statusDetail").textContent,/expired/);assert.equal(storage.size,0);
 element("mode").onclick();assert.equal(run("pins.length"),1);assert.equal(run("indicators().length"),4);
 console.log("PASS: indicator filters, exact-match evidence, expiry, provenance, mode isolation and authentication");
})().catch(e=>{console.error(e);process.exitCode=1;})
