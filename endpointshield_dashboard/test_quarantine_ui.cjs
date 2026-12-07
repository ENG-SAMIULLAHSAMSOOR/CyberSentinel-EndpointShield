const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const elements=new Map(),requests=[],storage=new Map();
function element(id){if(!elements.has(id))elements.set(id,{value:id==="file"?"safe.txt":"",checked:false,innerHTML:"",textContent:"",querySelectorAll:()=>[],reset(){}});return elements.get(id);}
let payload={lab:true,staging:"Test staging",recovered:"Test recovered",files:[{name:"safe.txt",size:10}],items:[{id:"Q-ABC",name:"<script>name</script>",state:"contained",size:10,sha256:"a".repeat(64),case_ref:"case",reason:"test",history:[]}]};
let status=200;
const ctx=vm.createContext({document:{getElementById:element},location:{hash:"#token=private",pathname:"/quarantine",search:""},history:{replaceState(){}},URLSearchParams,sessionStorage:{setItem:(k,v)=>storage.set(k,v),getItem:k=>storage.get(k)},console,fetch:async(path,opt)=>{requests.push([path,opt]);return {ok:status===200,status,json:async()=>status!==200?{error:"Access denied"}:opt.method==="POST"?{name:"safe.txt",sha256:"a".repeat(64),modified_ns:"1",size:10}:payload}}});
const run=s=>vm.runInContext(s,ctx);
(async()=>{
 run(fs.readFileSync("quarantine.js","utf8"));await new Promise(r=>setImmediate(r));
 assert.equal(requests[0][1].headers.Authorization,"Bearer private");
 assert.equal(element("modeBadge").textContent,"ISOLATED BENIGN LAB");
 assert.match(element("queue").innerHTML,/&lt;script&gt;name/);
 assert.equal(element("contain").disabled,true);
 element("inspect").onclick();await new Promise(r=>setImmediate(r));
 assert.equal(element("contain").disabled,true);
 element("confirmContain").checked=true;element("confirmContain").onchange();assert.equal(element("contain").disabled,false);
 element("file").onchange();assert.equal(element("contain").disabled,true);
 run("selected='Q-ABC';detail()");assert.equal(element("restore").disabled,true);
 element("confirmRestore").checked=true;element("confirmRestore").onchange();assert.equal(element("restore").disabled,false);
 status=401;await run("work(load)");assert.match(element("statusDetail").textContent,/Access denied/);
 console.log("PASS: authentication, safe escaping, lab labeling, explicit containment/recovery gating and error state");
})().catch(e=>{console.error(e);process.exitCode=1;});
