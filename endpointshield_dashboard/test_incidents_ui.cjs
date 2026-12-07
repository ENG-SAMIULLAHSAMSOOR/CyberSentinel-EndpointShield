const fs=require("node:fs"),vm=require("node:vm"),assert=require("node:assert/strict");
const elements=new Map(),storage=new Map(),requests=[];
function element(id){
 if(!elements.has(id))elements.set(id,{value:id==="source"?"timeline":"",innerHTML:"",textContent:"",querySelectorAll:()=>[],reset(){}});
 return elements.get(id);
}
const fixture={id:"INC-123456789ABC",title:"<script>case</script>",severity:"high",state:"new",owner:"Analyst",description:"test",created_at:"2026-12-08",updated_at:"2026-12-08",revision:1,notes:[],evidence:[],actions:[],audit:[],audit_valid:true,evidence_count:0,action_count:0};
let apiStatus=200;
const ctx=vm.createContext({document:{getElementById:element},location:{hash:"#token=test",pathname:"/incidents",search:""},history:{replaceState(){}},URLSearchParams,sessionStorage:{setItem:(k,v)=>storage.set(k,v),getItem:k=>storage.get(k)},console,fetch:async(path,opts)=>{requests.push([path,opts]);return {ok:apiStatus===200,status:apiStatus,json:async()=>apiStatus!==200?{error:"Access denied"}:path==="/api/incidents"&&!opts.method?{cases:[fixture],transitions:{new:["triage"]},candidates:[{source:"timeline",id:"TL-1",sha256:"digest",subject:"Test",summary:"Observed"}]}:fixture}}});
const run=s=>vm.runInContext(s,ctx);
(async()=>{
 run(fs.readFileSync("incidents.js","utf8"));await new Promise(r=>setImmediate(r));
 assert.equal(requests[0][1].headers.Authorization,"Bearer test");
 assert.match(element("queue").innerHTML,/&lt;script&gt;case/);
 element("search").value="nonsense";element("search").oninput();assert.match(element("queue").innerHTML,/No cases match/);
 element("search").value="";await run("work(async()=>{current=await api('/api/incidents/INC-123456789ABC');render()})");
 assert.match(element("editState").innerHTML,/triage/);assert.match(element("candidate").innerHTML,/TL-1/);
 await run("work(()=>mutate('note',{text:'test'}))");
 const post=requests.find(x=>x[1].method==="POST");assert.equal(JSON.parse(post[1].body).revision,1);
 apiStatus=401;await run("work(load)");assert.equal(element("statusDetail").textContent,"Access denied");
 run("token='';controls()");assert.equal(element("collect").disabled,true);
 console.log("PASS: authenticated loading, case filtering, escaped titles, evidence options, revisions and unavailable state");
})().catch(e=>{console.error(e);process.exitCode=1;});
