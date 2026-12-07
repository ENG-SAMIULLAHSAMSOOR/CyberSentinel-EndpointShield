const fs=require("fs"),vm=require("vm"),assert=require("node:assert/strict");
const elements=new Map(),requests=[],storage=new Map();
function element(id){if(!elements.has(id))elements.set(id,{value:id==="scope"?"operations":"",checked:false,innerHTML:"",textContent:"",querySelectorAll:()=>[]});return elements.get(id)}
const id="ES-REP-ABCDEF123456",b={id,title:"<Case report>",scope:"operations",case_id:null,analyst:"A",created_at:"2026-12-08T00:00:00Z",note:"<note>",summary:{records:1,sources:2,complete_sources:1,attention_sources:1,response_review_records:0,detection_severity:{low:1},case_severity:{},case_states:{}},sources:[{name:"Detection",status:"available",scope:"local",retained:1,total:1,omitted:0,captured_at:"t",records:[{sha256:"a".repeat(64),data:{title:"<script>"}}]},{name:"Timeline",status:"not_captured",scope:"session",retained:0,total:null,omitted:0,records:[]}],recommendations:["Review coverage"],limitations:["No attack verdict"]};
const report={body:b,sha256:"b".repeat(64)},header={id,title:b.title,created_at:b.created_at,scope:b.scope,case_id:null,summary:b.summary,sha256:report.sha256};
let archive=[],status=200;
const ctx=vm.createContext({document:{getElementById:element},location:{hash:"#token=private",pathname:"/reports",search:""},history:{replaceState(){}},URLSearchParams,sessionStorage:{setItem:(k,v)=>storage.set(k,v),getItem:k=>storage.get(k)},console,fetch:async(path,opt)=>{
 requests.push([path,opt]);if(status!==200)return {ok:false,status,json:async()=>({error:"Access denied"})};
 if(opt.method==="POST"){archive=[header];return {ok:true,status,json:async()=>report}}
 return {ok:true,status,json:async()=>path==="/api/reports"?{reports:archive,cases:[{id:"INC-ABCDEF123456",title:"Case"}],temporary:true}:report};
}});
const tick=()=>new Promise(r=>setImmediate(r));
(async()=>{
 vm.runInContext(fs.readFileSync("reports.js","utf8"),ctx);await tick();
 assert.equal(requests[0][0],"/api/reports");assert.equal(requests[0][1].headers.Authorization,"Bearer private");assert.equal(element("pdf").disabled,true);
 element("caseTemplate").onclick();assert.equal(element("create").disabled,true);
 element("caseId").value="INC-ABCDEF123456";element("caseId").onchange();assert.equal(element("create").disabled,false);
 element("opsTemplate").onclick();element("create").onclick();await tick();await tick();
 assert.equal(JSON.parse(requests.find(x=>x[1].method==="POST")[1].body).scope,"operations");
 assert.equal(element("bundle").disabled,false);
 assert.match(element("briefing").innerHTML,/&lt;Case report&gt;/);
 assert.match(element("sources").innerHTML,/not_captured/);assert.match(element("sources").innerHTML,/unknown/);
 assert.match(element("evidence").innerHTML,/&lt;script&gt;/);assert.match(element("integrity").innerHTML,/b{64}/);
 assert.match(element("priorities").innerHTML,/&lt;note&gt;/);
 status=401;element("refresh").onclick();await tick();assert.match(element("detail").textContent,/Access denied/);
 console.log("PASS: private report archive, case selection, compilation, provenance, evidence escaping, digest and unavailable handling");
})().catch(e=>{console.error(e);process.exitCode=1});
