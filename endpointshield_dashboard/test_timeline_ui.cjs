const assert=require("node:assert/strict"),vm=require("node:vm"),fs=require("node:fs");
const els=new Map();
function make(id){if(!els.has(id))els.set(id,{innerHTML:"",textContent:"",value:["search","note"].includes(id)?"":id==="sort"?"desc":"all",querySelectorAll:()=>[]});return els.get(id);}
let responses=[];
const ctx=vm.createContext({document:{getElementById:make},location:{hash:"",pathname:"/timeline",search:""},history:{},URLSearchParams,Date,Map,Set,console,fetch:async()=>({ok:true,json:async()=>responses.shift()}),setInterval:()=>1,clearInterval:()=>{}});
const run=x=>vm.runInContext(x,ctx);
(async()=>{
 run(fs.readFileSync("timeline.js","utf8"));
 assert.equal(run("events().length"),10);
 assert.match(make("timeline").innerHTML,/data-cap="2"/);
 assert.match(make("chain").innerHTML,/DEMO-7/);
 assert.match(make("detail").innerHTML,/ES-B01/);
 make("pin").onclick();make("pin").onclick();assert.equal(run("pins.length"),1);
 make("note").value="Synthetic analyst note";
 run("captureFilter=3;selected=null;render()");assert.equal(run("filtered().length"),1);
 assert.match(make("detail").innerHTML,/198.51.100.20/);
 make("allCaptures").onclick();assert.equal(run("filtered().length"),10);
 run("entityFilter='demo-process';render()");assert.equal(run("filtered().length"),5);
 make("clearEntity").onclick();assert.equal(run("filtered().length"),10);
 make("source").value="Integrity";make("level").value="review";run("table()");assert.equal(run("filtered().length"),1);
 make("search").value="config.txt";run("table()");assert.equal(run("filtered().length"),1);
 make("reset").onclick();assert.equal(run("filtered().length"),10);
 run("notebooks.demo={pins,note:'Synthetic analyst note'};live=true;payload=null;pins=notebooks.live.pins;selected=null;render()");
 assert.equal(make("export").disabled,true);assert.match(make("rows").innerHTML,/No matching/);
 const sample=run("({...demo,source:'endpoint_observation_timeline',mode:'read_only',host:'TEST',events:[],captures:[],capture_id:1})");
 responses.push(sample);run("token='test-session'");await run("collect()");assert.equal(run("events().length"),0);assert.equal(run("pins.length"),0);
 make("mode").onclick();assert.equal(run("live"),false);assert.equal(run("pins.length"),1);assert.equal(make("note").value,"Synthetic analyst note");
 console.log("PASS: chronology, capture filters, entity pivots, source/search filters, evidence pins, mode isolation, unavailable view");
})().catch(e=>{console.error(e);process.exitCode=1;});

// Independent startup tests: private launch, same-tab reload and rejected token.
(async()=>{
 const code=fs.readFileSync("timeline.js","utf8");
 const saved=new Map();const calls=[];
 function page(hash,status=200){
   const nodes=new Map();
   function el(id){if(!nodes.has(id))nodes.set(id,{innerHTML:"",textContent:"",value:["search","note"].includes(id)?"":id==="sort"?"desc":"all",querySelectorAll:()=>[]});return nodes.get(id);}
   const context=vm.createContext({
     document:{getElementById:el},location:{hash,pathname:"/timeline",search:""},
     history:{replaceState:()=>{}},sessionStorage:{setItem:(k,v)=>saved.set(k,v),getItem:k=>saved.get(k),removeItem:k=>saved.delete(k)},
     URLSearchParams,Date,Map,Set,console,setInterval:()=>1,clearInterval:()=>{},
     fetch:async(url,opts)=>{calls.push(opts.headers.Authorization);return {ok:status===200,status,json:async()=>({source:"endpoint_observation_timeline",host:"TEST",events:[],captures:[],coverage:{},limit:600,evicted:0,omitted:0,capture_id:1})};}
   });
   vm.runInContext(code,context);
   return {el,run:s=>vm.runInContext(s,context)};
 }
 const flush=()=>new Promise(resolve=>setImmediate(resolve));
 let p=page("#token=abc123&live=1&search=5678");await flush();
 assert.equal(p.run("live"),true);assert.equal(p.el("search").value,"5678");
 assert.equal(calls.at(-1),"Bearer abc123");assert.equal(p.el("status").textContent,"Observed chronology ready");
 assert.match(p.el("windowSummary").textContent,/0 displayed captures/);
 p=page("");p.el("mode").onclick();await flush();assert.equal(calls.at(-1),"Bearer abc123");
 p=page("#token=bad&live=1",401);await flush();
 assert.match(p.el("statusDetail").textContent,/expired or invalid/);
 assert.equal(p.el("capture").disabled,true);assert.equal(saved.size,0);
 let before=calls.length;p=page("#live=1");await flush();
 assert.equal(calls.length,before);assert.match(p.el("statusDetail").textContent,/Private session missing/);
 console.log("PASS: automatic live launch, private session reload, 401 handling and cleared demo totals");
})().catch(e=>{console.error(e);process.exitCode=1;});
