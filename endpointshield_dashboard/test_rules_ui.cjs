const fs=require("fs"),vm=require("vm"),assert=require("node:assert/strict");
const elements=new Map(),requests=[],storage=new Map();
function element(id){if(!elements.has(id))elements.set(id,{value:"",checked:false,innerHTML:"",textContent:"",querySelectorAll:()=>[]});return elements.get(id)}
const rule={name:"<Review>",description:"test",severity:"low",source:"process",mode:"all",conditions:[{field:"name",op:"eq",value:"pwsh.exe"}]};
let r={id:"ES-R-1",version:1,rule,status:"draft",test:null,created:"2026-12-08"};
let d={temporary:true,rules:[r],history:[r],audit:[],latest:null,fields:{process:{name:"text"},network:{state:"text"}},operators:{text:["eq","contains"]},severities:["low"],templates:[]};
let unauthorized=false;
const ctx=vm.createContext({document:{getElementById:element},location:{hash:"#token=secret",pathname:"/rules",search:""},history:{replaceState(){}},URLSearchParams,sessionStorage:{setItem:(k,v)=>storage.set(k,v),getItem:k=>storage.get(k)},window:{confirm:()=>true},console,fetch:async(path,opt)=>{
 requests.push([path,opt]);if(unauthorized)return {ok:false,status:401,json:async()=>({error:"Access denied"})};
 if(opt.method==="POST"){let q=JSON.parse(opt.body);
  if(q.op==="test"){r={...r,version:2,test:{passed:true,count:2,cases:[{name:"positive",expected:"match",observed:"match",passed:true,trace:["match"]},{name:"negative",expected:"no_match",observed:"no_match",passed:true,trace:["no_match"]}]}};}
  if(q.op==="enable")r={...r,version:3,status:"enabled"};
  if(q.op==="scan")d.latest={time:"2026-12-08",duration_ms:1,coverage:{process:{available:true,sampled:3,total:3}},summary:[{id:r.id,version:3,name:r.rule.name,match:1,no_match:1,unknown:1}],matches:[{id:r.id,version:3,name:r.rule.name,severity:"low",source:"process",row:1,evidence:{name:"<script>"},trace:["match"]}]};
  d.rules=[r];d.history=[r];}
 return {ok:true,status:200,json:async()=>d};
}});
const tick=()=>new Promise(r=>setImmediate(r));
(async()=>{
 vm.runInContext(fs.readFileSync("rules.js","utf8"),ctx);await tick();
 assert.equal(requests[0][0],"/api/rules");assert.equal(requests[0][1].headers.Authorization,"Bearer secret");
 assert.match(element("catalog").innerHTML,/&lt;Review&gt;/);assert.equal(element("enable").disabled,true);
 element("fixtures").value=JSON.stringify([{name:"positive",row:{name:"pwsh.exe"},expected:true},{name:"negative",row:{name:"other"},expected:false}]);element("test").onclick();await tick();
 assert.match(element("tests").innerHTML,/2\/2 fixtures passed/);assert.equal(element("enable").disabled,true);
 element("approve").checked=true;element("approve").onchange();assert.equal(element("enable").disabled,false);
 element("enable").onclick();await tick();assert.equal(element("scan").disabled,false);
 let q=JSON.parse(requests.find(x=>x[1].method==="POST"&&JSON.parse(x[1].body).op==="enable")[1].body);
 assert.equal(q.version,2);assert.equal(q.confirm,"ENABLE");
 element("scan").onclick();await tick();assert.match(element("matrix").innerHTML,/Outcome distribution/);
 assert.match(element("evidence").innerHTML,/&lt;script&gt;/);assert.match(element("coverage").innerHTML,/3 sampled/);
 element("name").value="edit";element("name").oninput();assert.equal(element("test").disabled,true);
 unauthorized=true;element("refresh").onclick();await tick();assert.match(element("detail").textContent,/Access denied/);
 console.log("PASS: private rule editor, saved revision testing, explicit activation, live evidence, escaping, dirty editor and unavailable handling");
})().catch(e=>{console.error(e);process.exitCode=1});
