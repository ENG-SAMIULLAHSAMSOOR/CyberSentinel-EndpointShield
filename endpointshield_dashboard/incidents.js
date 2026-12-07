"use strict";
const $=id=>document.getElementById(id), esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icons={monitor:'<rect x="3" y="3" width="18" height="13" rx="1"/><path d="M12 16v4M7 21h10"/>',layers:'<path d="m12 2 10 6-10 6L2 8Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',target:'<circle cx="12" cy="12" r="7"/><path d="M12 1v6m0 10v6M1 12h6m10 0h6"/>',alert:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>',activity:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',gear:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M20 4l-2 2M6 18l-2 2"/>',list:'<path d="M8 5h13M8 12h13M8 19h13M3 5h1M3 12h1M3 19h1"/>',network:'<circle cx="12" cy="4" r="3"/><circle cx="4" cy="20" r="3"/><circle cx="20" cy="20" r="3"/><path d="M12 7v5m-8 5v-5h16v5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 4v3"/>',file:'<path d="M5 2h9l5 5v15H5Zm9 0v6h5M8 13h8m-8 4h8"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 3"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',box:'<rect x="3" y="6" width="18" height="15" rx="2"/><path d="M8 6V3h8v3M3 11h18"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',shield:'<path d="M12 2 21 6v7c0 5-4 8-9 10-5-2-9-5-9-10V6Z"/><path d="m8 12 3 3 5-6"/>'};
function icon(name,size=18){return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">'+(icons[name]||icons.file)+'</svg>'}
const groups=[["Overview",["Security Dashboard","grid"],["Live Activity","activity"]],["Endpoints",["Device Inventory","monitor"],["Agent Management","gear"],["Process Explorer","list"],["Network Connections","network"]],["Detection",["Security Alerts","alert"],["Behavioral Analysis","activity"],["Malware Detection","shield"],["Ransomware Detection","lock"],["File Integrity","file"]],["Investigation",["Threat Hunting","target"],["Attack Timeline","clock"],["MITRE ATT&CK","network"],["Threat Intelligence","globe"]],["Response",["Incident Management","box"],["Quarantine","shield"],["Process Termination","terminal"],["Isolation","monitor"]],["Administration",["Rules","file"],["Reports","file"],["Audit Logs","list"],["Settings","gear"]]];
const active="Incident Management";
$("nav").innerHTML=groups.map(g=>'<h3>'+esc(g[0])+'</h3>'+g.slice(1).map(([n,i])=>'<button type="button" class="'+(n===active?"active":"")+'" data-nav="'+esc(n)+'" '+(n===active?'aria-current="page"':'')+'>'+icon(i)+esc(n)+'</button>').join("")).join("");
const launchParams=new URLSearchParams(location.hash.slice(1));
let token=launchParams.get("token")||"";
// Tab-scoped and origin-scoped only; never use localStorage or log the token.
try{if(token)sessionStorage.setItem("endpointshield.incidents.token",token);else token=sessionStorage.getItem("endpointshield.incidents.token")||"";}catch(_){}
if(location.hash)history.replaceState(null,"",location.pathname+location.search);
const states=["new","triage","investigating","containment_review","resolved","closed"];
const sev=["critical","high","medium","low","informational"];
const pretty=x=>String(x||"").replaceAll("_"," ");
let cases=[],candidates=[],transitions={},current=null,busy=false,lab=false;
const v=id=>$(id).value, set=(id,x)=>{$(id).value=x??""}, msg=(x,y="")=>{$("status").textContent=x;$("statusDetail").textContent=y};
const option=(x,label=x)=>'<option value="'+esc(x)+'">'+esc(label)+'</option>';
const empty=x=>'<p class="inc-empty">'+esc(x)+'</p>';
async function api(path,data){
 const opts={headers:{Authorization:"Bearer "+token},cache:"no-store"};
 if(data){opts.method="POST";opts.headers["Content-Type"]="application/json";opts.body=JSON.stringify(data);}
 const r=await fetch(path,opts);let p;try{p=await r.json()}catch(_){throw Error("Local API status "+r.status)}
 if(!r.ok)throw Error(p.error||"Local API status "+r.status);return p;
}
function queue(){
 const q=v("search").trim().toLowerCase(),s=v("filter"),st=v("stateFilter");
 const rows=cases.filter(c=>(!s||c.severity===s)&&(!st||c.state===st)&&(!q||[c.title,c.owner,c.id].join(" ").toLowerCase().includes(q)));
 $("queue").innerHTML=rows.map(c=>'<button type="button" class="inc-case '+(current?.id===c.id?"selected":"")+'" data-case="'+esc(c.id)+'"><span class="inc-case-top"><span>'+esc(c.id)+'</span><span class="inc-sev '+esc(c.severity)+'">'+esc(c.severity)+'</span></span><strong>'+esc(c.title)+'</strong><span>'+esc(pretty(c.state))+' · '+esc(c.owner||"Unassigned")+' · '+c.evidence_count+' evidence</span></button>').join("")||empty("No cases match. Create an incident to begin.");
 $("queue").querySelectorAll("[data-case]").forEach(b=>b.onclick=()=>work(async()=>{current=await api("/api/incidents/"+b.dataset.case);render();}));
}
function render(){
 $("modeBadge").textContent=lab?"ISOLATED VALIDATION":"PRIVATE LOCAL WORKSPACE";
 $("metrics").innerHTML=[["Open cases",cases.filter(c=>!["resolved","closed"].includes(c.state)).length,"cyan"],["Critical / high",cases.filter(c=>["critical","high"].includes(c.severity)&&!["resolved","closed"].includes(c.state)).length,"amber"],["Investigating",cases.filter(c=>c.state==="investigating").length,"purple"],["Resolved / closed",cases.filter(c=>["resolved","closed"].includes(c.state)).length,"green"],["Preserved evidence",cases.reduce((n,c)=>n+c.evidence_count,0),"cyan"]].map(([l,n,col])=>'<div class="inc-metric '+col+'"><span>'+esc(l)+'</span><strong>'+n+'</strong></div>').join("");
 queue();const c=current;
 $("stamp").textContent=c?c.id+" / "+c.revision:"—";
 $("caseTitle").textContent=c?c.title:"Select an incident";
 $("caseMeta").textContent=c?("Created "+c.created_at+" · Updated "+c.updated_at):"Open or select an incident to access case controls.";
 $("stages").innerHTML=states.map(s=>'<span class="'+(c?.state===s?"selected":"")+'">'+esc(pretty(s))+'</span>').join("");
 $("editSeverity").innerHTML=sev.map(x=>option(x)).join("");
 $("editState").innerHTML=c?[c.state,...(transitions[c.state]||[])].map(x=>option(x,pretty(x))).join(""):"";
 set("editTitle",c?.title);set("editSeverity",c?.severity);set("editOwner",c?.owner);set("editState",c?.state);set("editDescription",c?.description);
 const available=candidates.filter(x=>x.source===v("source"));
 $("candidate").innerHTML=available.map(x=>option(x.sha256,(x.lab?"[LAB] ":"")+x.subject+" — "+x.summary+" ["+x.id+"]")).join("")||option("","No retained candidates");
 $("evidence").innerHTML=(c?.evidence||[]).map(e=>'<details class="inc-record"><summary>'+esc(e.source)+' · '+esc(e.subject)+(e.lab?' [LAB]':'')+'</summary><p>'+esc(e.summary)+' · '+esc(e.attached_at)+'</p><code>'+esc(e.sha256)+'</code><pre>'+esc(JSON.stringify(e.record,null,2))+'</pre></details>').join("")||empty("No evidence attached.");
 $("notes").innerHTML=(c?.notes||[]).slice().reverse().map(n=>'<article class="inc-record"><small>'+esc(n.time)+'</small><p>'+esc(n.text)+'</p></article>').join("")||empty("No notes recorded.");
 $("actions").innerHTML=(c?.actions||[]).map(a=>'<article class="inc-record"><strong>'+esc(a.title)+'</strong><p>'+esc(a.state)+' · '+esc(a.owner||"Unassigned")+'</p><p>'+esc(a.note)+'</p></article>').join("")||empty("No tasks planned.");
 $("actionSelect").innerHTML=(c?.actions||[]).filter(a=>a.state==="planned").map(a=>option(a.id,a.title)).join("")||option("","No planned tasks");
 $("integrity").textContent=c?(c.audit_valid?"Hash-chain and evidence digest checks passed. Not tamper-proof.":"Consistency check failed. Case changes blocked."):"No case selected.";
 $("audit").innerHTML=(c?.audit||[]).slice().reverse().map(a=>'<details class="inc-record"><summary>Revision '+a.revision+' · '+esc(a.operation)+'</summary><small>'+esc(a.time)+'</small><pre>'+esc(JSON.stringify(a.detail,null,2))+'</pre><code>'+esc(a.sha256)+'</code></details>').join("")||empty("No revision history.");
 controls();
}
function controls(){
 for(const id of ["createForm","editForm","noteForm","actionForm","outcomeForm"]){
  const disabled=busy||!token||(id!=="createForm"&&(!current||!current.audit_valid))||(id==="outcomeForm"&&!v("actionSelect"));
  $(id).querySelectorAll("input,select,textarea,button").forEach(e=>e.disabled=disabled);
 }
 $("collect").disabled=busy||!token;$("refresh").disabled=busy||!token;$("attach").disabled=busy||!current?.audit_valid||!v("candidate");$("export").disabled=busy||!current;
}
async function load(){
 let p=await api("/api/incidents");cases=p.cases;candidates=p.candidates;transitions=p.transitions;lab=!!p.lab;
 if(current)current=await api("/api/incidents/"+current.id);
 render();
}
async function work(fn){
 if(busy||!token)return;
 busy=true;controls();msg("Working…","Local authenticated request");
 try{await fn();msg("Case workspace ready",lab?"Isolated practice case store; no operational data.":"Local records only · no automated response.");}
 catch(e){msg("Request unavailable",e.message);}
 finally{busy=false;controls();}
}
async function mutate(op,fields){
 const data={op,...fields};if(op!=="create"){data.id=current.id;data.revision=current.revision;}
 current=await api("/api/incidents",data);
 // Update selected item immediately even if a subsequent refresh fails.
 const item={...current,evidence_count:current.evidence.length,action_count:current.actions.length};
 cases=[item,...cases.filter(c=>c.id!==item.id)];render();await load();
}
function form(id,fn){$(id).onsubmit=e=>{e.preventDefault();work(fn)};}
form("createForm",async()=>{await mutate("create",{title:v("createTitle"),owner:v("createOwner"),severity:v("createSeverity"),description:v("createDescription")});$("createForm").reset();});
form("editForm",()=>mutate("update",{title:v("editTitle"),owner:v("editOwner"),severity:v("editSeverity"),state:v("editState"),description:v("editDescription")}));
form("noteForm",async()=>{await mutate("note",{text:v("noteText")});set("noteText","");});
form("actionForm",async()=>{await mutate("action_add",{title:v("actionTitle"),owner:v("actionOwner")});$("actionForm").reset();});
form("outcomeForm",async()=>{await mutate("action_state",{action_id:v("actionSelect"),state:v("actionState"),note:v("actionOutcome")});set("actionOutcome","");});
$("refresh").onclick=()=>work(load);
$("collect").onclick=()=>work(async()=>{const s=v("source");if(!["timeline","detection","attack","intel"].includes(s))throw Error("Invalid source");await api("/api/"+s);await load();});
$("attach").onclick=()=>work(async()=>{const e=candidates.find(x=>x.source===v("source")&&x.sha256===v("candidate"));if(e)await mutate("attach",{source:e.source,reference:e.id,sha256:e.sha256});});
$("source").onchange=()=>{const available=candidates.filter(x=>x.source===v("source"));$("candidate").innerHTML=available.map(x=>option(x.sha256,(x.lab?"[LAB] ":"")+x.subject+" — "+x.summary+" ["+x.id+"]")).join("")||option("","No retained candidates");controls();};
$("candidate").onchange=controls;
for(const id of ["search","filter","stateFilter"])$(id).oninput=queue;
$("export").onclick=()=>{if(!current)return;const blob=new Blob([JSON.stringify({schema:1,isolated_validation:lab,case:current},null,2)],{type:"application/json"});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=current.id+".json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
const routes={"Security Dashboard":"/","Live Activity":"/activity","Device Inventory":"/inventory","Agent Management":"/agents","Process Explorer":"/processes","Network Connections":"/network","Security Alerts":"/alerts","Behavioral Analysis":"/behavior","Malware Detection":"/malware","Ransomware Detection":"/ransomware","File Integrity":"/fim","Threat Hunting":"/hunting","Attack Timeline":"/timeline","MITRE ATT&CK":"/attack","Threat Intelligence":"/intel","Incident Management":"/incidents","Quarantine":"/quarantine","Process Termination":"/response-process","Isolation":"/isolation"};
$("nav").querySelectorAll("[data-nav]").forEach(b=>b.onclick=()=>{if(b.dataset.nav==="Settings"){location.assign("/settings"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Audit Logs"){location.assign("/audit"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Reports"){location.assign("/reports"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Rules"){location.assign("/rules"+(token?"#token="+encodeURIComponent(token):""));return;}const p=routes[b.dataset.nav];if(p&&b.dataset.nav!==active)location.assign(p+(token?"#token="+encodeURIComponent(token):""));else if(!p)msg("Module planned","This response or administration module has not yet been implemented.");});
render();if(token)work(load);else msg("Private session required","Run launch_incidents.py to open an authenticated workspace.");
