const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const els=new Map(),storage=new Map();
function element(id){if(!els.has(id))els.set(id,{value:["note","search"].includes(id)?"":"all",innerHTML:"",textContent:"",querySelectorAll:()=>[]});return els.get(id);}
let status=200;
const ctx=vm.createContext({document:{getElementById:element},location:{hash:"#token=test",pathname:"/attack",search:""},history:{replaceState(){}},URLSearchParams,sessionStorage:{setItem:(k,v)=>storage.set(k,v),getItem:k=>storage.get(k),removeItem:k=>storage.delete(k)},console,fetch:async()=>({ok:status===200,status,json:async()=>({source:"endpoint_attack_mapping",host:"TEST",records:[],coverage:{process_available:true,process_sampled:10,timeline_records:0},omitted:0})})});
const run=s=>vm.runInContext(s,ctx);
(async()=>{
 run(fs.readFileSync("attack-catalog.js","utf8"));run(fs.readFileSync("attack.js","utf8"));
 assert.equal(run("A.length"),15);assert.equal(run("all().length"),5);
 assert.match(element("matrix").innerHTML,/Defense Impairment/);
 element("pin").onclick();element("pin").onclick();assert.equal(run("pins.length"),1);
 run("selectTactic('TA0007')");assert.equal(run("filter().length"),1);
 run("selectTech('T1033')");assert.match(element("brief").innerHTML,/Official ATT/);
 element("reset").onclick();element("level").value="review";element("level").onchange();assert.equal(run("filter().length"),2);
 element("reset").onclick();element("search").value="python";element("search").oninput();assert.equal(run("filter().length"),1);
 element("mode").onclick();await new Promise(r=>setImmediate(r));assert.equal(run("live"),true);assert.equal(run("all().length"),0);assert.equal(run("pins.length"),0);
 status=401;await run("collect()");assert.match(element("statusDetail").textContent,/Session expired/);assert.equal(storage.size,0);
 element("mode").onclick();assert.equal(run("pins.length"),1);assert.equal(run("all().length"),5);
 console.log("PASS: tactic map, evidence filters, technique briefing, private mode, pin isolation, 401 handling");
})().catch(e=>{console.error(e);process.exitCode=1;})
