const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const elements=new Map(),requests=[],storage=new Map();
function element(id){if(!elements.has(id))elements.set(id,{value:"",checked:false,innerHTML:"",textContent:"",querySelectorAll:()=>[],reset(){}});return elements.get(id);}
let payload={lab:true,session:"s",max_children:3,children:[{id:"PR-ABC",pid:42,created:"2026-12-08T00:00:00Z",name:"<script>fixture</script>",state:"running",eligible:true,exit_code:null}],events:[]};
let status=200;
const context=vm.createContext({document:{getElementById:element},location:{hash:"#token=private",pathname:"/response-process",search:""},history:{replaceState(){}},URLSearchParams,sessionStorage:{setItem:(k,v)=>storage.set(k,v),getItem:k=>storage.get(k)},console,fetch:async(path,opt)=>{requests.push([path,opt]);return {ok:status===200,status,json:async()=>status!==200?{error:"Access denied"}:opt.method==="POST"?{...payload.children[0],outcome:"exit_observed"}:payload}}});
const run=s=>vm.runInContext(s,context);
(async()=>{
 run(fs.readFileSync("response-process.js","utf8"));await new Promise(r=>setImmediate(r));
 assert.equal(requests[0][1].headers.Authorization,"Bearer private");
 assert.match(element("queue").innerHTML,/&lt;script&gt;fixture/);
 assert.equal(element("start").disabled,true);
 element("confirmStart").checked=true;element("confirmStart").onchange();assert.equal(element("start").disabled,false);
 run("selected='PR-ABC';detail()");assert.equal(element("terminate").disabled,true);
 element("confirmTerminate").checked=true;element("confirmTerminate").onchange();assert.equal(element("terminate").disabled,false);
 element("reason").value="Test";element("terminateForm").onsubmit({preventDefault(){}});await new Promise(r=>setImmediate(r));
 const sent=JSON.parse(requests.find(x=>x[1].method==="POST")[1].body);assert.equal(sent.pid,42);assert.equal(sent.created,payload.children[0].created);assert.equal(sent.confirm,"TERMINATE");
 payload.children[0].eligible=false;payload.children[0].state="exited";await run("work(load)");assert.equal(element("terminate").disabled,true);
 status=401;await run("work(load)");assert.match(element("statusDetail").textContent,/Access denied/);
 console.log("PASS: authentication, escaped process labels, identity-bound approval, exited-target rejection and error handling");
})().catch(e=>{console.error(e);process.exitCode=1;});
