"use strict";
const $=id=>document.getElementById(id), esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icons={monitor:'<rect x="3" y="3" width="18" height="13" rx="1"/><path d="M12 16v4M7 21h10"/>',layers:'<path d="m12 2 10 6-10 6L2 8Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',target:'<circle cx="12" cy="12" r="7"/><path d="M12 1v6m0 10v6M1 12h6m10 0h6"/>',alert:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>',activity:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',gear:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M20 4l-2 2M6 18l-2 2"/>',list:'<path d="M8 5h13M8 12h13M8 19h13M3 5h1M3 12h1M3 19h1"/>',network:'<circle cx="12" cy="4" r="3"/><circle cx="4" cy="20" r="3"/><circle cx="20" cy="20" r="3"/><path d="M12 7v5m-8 5v-5h16v5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 4v3"/>',file:'<path d="M5 2h9l5 5v15H5Zm9 0v6h5M8 13h8m-8 4h8"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 3"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',box:'<rect x="3" y="6" width="18" height="15" rx="2"/><path d="M8 6V3h8v3M3 11h18"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',shield:'<path d="M12 2 21 6v7c0 5-4 8-9 10-5-2-9-5-9-10V6Z"/><path d="m8 12 3 3 5-6"/>'};
function icon(name,size=18){return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">'+(icons[name]||icons.file)+'</svg>'}
const groups=[["Overview",["Security Dashboard","grid"],["Live Activity","activity"]],["Endpoints",["Device Inventory","monitor"],["Agent Management","gear"],["Process Explorer","list"],["Network Connections","network"]],["Detection",["Security Alerts","alert"],["Behavioral Analysis","activity"],["Malware Detection","shield"],["Ransomware Detection","lock"],["File Integrity","file"]],["Investigation",["Threat Hunting","target"],["Attack Timeline","clock"],["MITRE ATT&CK","network"],["Threat Intelligence","globe"]],["Response",["Incident Management","box"],["Quarantine","shield"],["Process Termination","terminal"],["Isolation","monitor"]],["Administration",["Rules","file"],["Reports","file"],["Audit Logs","list"],["Settings","gear"]]];
const active="Isolation";
$("nav").innerHTML=groups.map(g=>'<h3>'+esc(g[0])+'</h3>'+g.slice(1).map(([n,i])=>'<button type="button" class="'+(n===active?"active":"")+'" data-nav="'+esc(n)+'" '+(n===active?'aria-current="page"':'')+'>'+icon(i)+esc(n)+'</button>').join("")).join("");
const launchParams=new URLSearchParams(location.hash.slice(1));
let token=launchParams.get("token")||"";
// Tab-scoped and origin-scoped only; never use localStorage or log the token.
try{if(token)sessionStorage.setItem("endpointshield.isolation.token",token);else token=sessionStorage.getItem("endpointshield.isolation.token")||"";}catch(_){}
if(location.hash)history.replaceState(null,"",location.pathname+location.search);
const v=id=>$(id).value,empty=t=>'<p class="inc-empty">'+esc(t)+'</p>',pretty=x=>String(x||"").replaceAll("_"," ");
let data=null,busy=false,profile="isolate_data",selected="workload",operation=null,historyID=null;
const msg=(a,b="")=>{$("status").textContent=a;$("statusDetail").textContent=b};
async function api(payload){
 const opts={headers:{Authorization:"Bearer "+token},cache:"no-store"};
 if(payload){opts.method="POST";opts.headers["Content-Type"]="application/json";opts.body=JSON.stringify(payload)}
 const r=await fetch("/api/isolation-advanced",opts);let j;try{j=await r.json()}catch(_){throw Error("API status "+r.status)}if(!r.ok)throw Error(j.error||"API status "+r.status);return j;
}
const resultClass=x=>x==="reachable"?"ok":x==="refused"?"blocked":"uncertain";
const rowFor=(measurement,id)=>measurement?.channels?.find(r=>r.channel===id);
const stateOf=(measurement,id)=>rowFor(measurement,id)?.result||"not sampled";
const badge=x=>'<span class="iso-badge '+resultClass(x)+'">'+esc(pretty(x))+'</span>';
function controls(){
 const active=data&&data.state!=="inactive";
 $("refresh").disabled=busy||!token;$("probe").disabled=busy||!token||!active;$("export").disabled=busy||!data;
 $("preview").disabled=busy||!token||!active;$("start").disabled=busy||!token||!data||active;$("stop").disabled=busy||!token||!active;
 $("apply").disabled=busy||!token||!operation||!$("confirm").checked||(operation==="apply"&&!data?.plan);
}
function bind(container,attr,fn){$(container).querySelectorAll("["+attr+"]").forEach(b=>b.onclick=()=>{if(!busy)fn(b.getAttribute(attr))})}
function inspection(){
 const r=rowFor(data?.verification,selected),c=data?.channels.find(c=>c.id===selected);
 $("inspection").innerHTML=c?'<strong>'+esc(c.label)+'</strong> · port '+esc(c.port)+' · '+(c.listener_open?"Listener open":"Listener not open")+' '+badge(r?.result||"not sampled")+(r?'<p>Expected: '+esc(r.expected)+' · Probe '+esc(r.duration_ms)+' ms'+(r.error_codes?' · socket codes '+esc(JSON.stringify(r.error_codes)):'')+'</p>':''):"Select a channel.";
}
function renderHistory(){
 const rows=(data?.events||[]).filter(e=>e.session===data.session&&e.verification&&e.outcome!=="requested").slice(0,16).reverse();
 const ch=data?.channels||[];
 $("heatmap").innerHTML=rows.length?'<table><thead><tr><th>CHANNEL</th>'+rows.map(e=>'<th><button class="iso-cellhead" data-event="'+esc(e.event_id)+'">#'+esc(e.revision)+'<small>'+esc(e.operation)+'</small></button></th>').join("")+'</tr></thead><tbody>'+ch.map(c=>'<tr><th>'+esc(c.label)+'</th>'+rows.map(e=>{const status=stateOf(e.verification,c.id);return '<td><button data-event="'+esc(e.event_id)+'" class="iso-cell '+resultClass(status)+'" title="'+esc(status)+'">'+(status==="reachable"?"R":status==="refused"?"B":"?")+'</button></td>'}).join("")+'</tr>').join("")+'</tbody></table>':empty("No measured operation history.");
 bind("heatmap","data-event",id=>{historyID=id;historyDetail()});historyDetail();
}
function historyDetail(){
 const e=data?.events.find(x=>x.event_id===historyID);
 $("historyDetail").innerHTML=e?'<strong>Revision '+esc(e.revision)+' · '+esc(e.operation)+'</strong><p>'+esc(e.time)+' · '+esc(e.reason)+'</p>'+e.verification.channels.map(c=>'<span>'+esc(c.label)+' '+badge(c.result)+'</span>').join(" "):"Select a column to inspect a measured event. R = reachable, B = refused, ? = unverified.";
}
function ledger(){
 const f=v("eventFilter"),q=v("search").toLowerCase();
 $("events").innerHTML=(data?.events||[]).filter(e=>(!f||e.operation===f)&&[e.operation,e.reason,e.case_ref,e.outcome].join(" ").toLowerCase().includes(q)).map(e=>'<article class="inc-record rp-event"><div><small>'+esc(e.time)+'</small><strong>'+esc(e.operation)+' · '+esc(e.outcome)+'</strong><small>Revision '+esc(e.revision)+'</small></div><div><p>'+esc(e.reason)+'</p><small>'+esc(e.case_ref||"Unassigned")+'</small></div></article>').join("")||empty("No matching records.");
}
function planView(){
 const p=data?.plan;
 $("plan").innerHTML=operation==="start"||operation==="stop"?'<div class="iso-plan-note">'+(operation==="start"?"Open all four owned loopback listeners.":"Close all four owned lab listeners and clear the session baseline.")+'</div>':p&&operation==="apply"?'<div class="iso-plan-note">Preview ID '+esc(p.id.slice(0,12))+' · expires within '+esc(p.remaining_seconds)+' seconds (at last refresh)</div><table class="iso-table"><thead><tr><th>Service</th><th>Current</th><th>Planned</th></tr></thead><tbody>'+p.changes.map(c=>'<tr><td>'+esc(c.label)+'</td><td>'+esc(c.before)+'</td><td class="'+(c.before!==c.after?"iso-changed":"")+'">'+esc(c.after)+'</td></tr>').join("")+'</tbody></table>':empty("Generate a policy preview to inspect its exact changes.");
 $("actionHint").textContent=operation?"Pending approval: "+operation:"Select a profile, start or stop the lab.";
}
function render(){
 const current=data?.verification,ch=data?.channels||[],total=ch.length;
 $("modeBadge").textContent=data?.temporary?"TEMPORARY VALIDATION LAB":"LOOPBACK RESPONSE LAB";
 $("metrics").innerHTML=[["Applied policy",pretty(data?.profile||"inactive"),"cyan"],["Verified checks",current?current.matched+"/"+total:"—","green"],["Refused channels",current?current.channels.filter(c=>c.result==="refused").length:"—","purple"],["Management",stateOf(current,"management"),"green"],["Probe latency",current?current.duration_ms+" ms":"—","amber"]].map(([l,n,c])=>'<div class="inc-metric '+c+'"><span>'+esc(l)+'</span><strong class="iso-metric">'+esc(n)+'</strong></div>').join("");
 $("topology").innerHTML='<div class="iso-core"><span>LOCAL ENDPOINT LAB</span><strong>'+esc(data?.state||"connecting")+'</strong><small>127.0.0.1</small></div><div class="iso-spokes">'+ch.map(c=>{const s=stateOf(current,c.id);return '<button class="iso-service '+resultClass(s)+(selected===c.id?" selected":"")+'" data-channel="'+esc(c.id)+'"><span class="iso-dot '+resultClass(s)+'"></span><strong>'+esc(c.label)+'</strong><small>TCP '+esc(c.port??"—")+'</small>'+badge(s)+'</button>'}).join("")+'</div>';
 bind("topology","data-channel",id=>{selected=id;render()});inspection();
 $("profiles").innerHTML=(data?.profiles||[]).map(p=>'<button class="iso-profile '+(p.id===profile?"selected":"")+'" data-profile="'+esc(p.id)+'"><span><strong>'+esc(p.label)+'</strong><small>'+esc(p.blocked.length)+' / 3 data services targeted</small></span><span class="iso-count">'+esc(p.blocked.length)+'</span></button>').join("");
 bind("profiles","data-profile",id=>{profile=id;operation=null;$("confirm").checked=false;render()});
 $("comparison").innerHTML=ch.length?'<table class="iso-table"><thead><tr><th>Service</th><th>Baseline</th><th>Current</th><th>Policy match</th></tr></thead><tbody>'+ch.map(c=>{const r=rowFor(current,c.id);return '<tr><td>'+esc(c.label)+'</td><td>'+badge(stateOf(data?.baseline,c.id))+'</td><td>'+badge(stateOf(current,c.id))+'</td><td>'+ (r?esc(r.result===r.expected?"Matched":"Review"):"—")+'</td></tr>'}).join("")+'</tbody></table>':empty("Start the lab to establish a baseline.");
 $("measurement").textContent=current?"Last measured: "+current.time+" · "+current.duration_ms+" ms total":"No samples yet.";
 planView();renderHistory();ledger();controls();
}
function reset(){operation=null;$("confirm").checked=false}
async function load(){data=await api();reset();render()}
async function work(fn){if(busy||!token)return;busy=true;controls();msg("Working…","Measuring or updating owned local services.");try{const message=await fn();msg("Response center ready",message||"Local lab only.");}catch(e){msg("Operation not verified",e.message);try{await load()}catch(_){}}finally{busy=false;controls()}}
function request(op,extra={}){return api({op,session:data.session,revision:data.revision,...extra})}
$("refresh").onclick=()=>work(load);$("probe").onclick=()=>work(async()=>{data=await request("probe");reset();render();return data.state==="verified"?"All measured results match the policy.":"One or more measurements require review."});
$("start").onclick=()=>{operation="start";$("confirm").checked=false;render()};$("stop").onclick=()=>{operation="stop";$("confirm").checked=false;render()};
$("preview").onclick=()=>work(async()=>{data=await request("preview",{profile});operation="apply";$("confirm").checked=false;render();return "Policy preview created. No socket changes yet."});
$("confirm").onchange=controls;
$("applyForm").onsubmit=e=>{e.preventDefault();if(!operation||!$("confirm").checked)return;work(async()=>{const op=operation;data=await request(op,{confirm:op.toUpperCase(),reason:v("reason"),case_ref:v("caseRef"),plan_id:data.plan?.id});reset();$("reason").value="";render();return data.state==="review"?"Review unverified measurements; no success asserted.":"Current lab state: "+data.state})};
$("search").oninput=ledger;$("eventFilter").onchange=ledger;
$("export").onclick=()=>{if(!data)return;const url=URL.createObjectURL(new Blob([JSON.stringify({schema:2,...data,plan:undefined},null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="EndpointShield-containment-evidence.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
const routes={"Security Dashboard":"/","Live Activity":"/activity","Device Inventory":"/inventory","Agent Management":"/agents","Process Explorer":"/processes","Network Connections":"/network","Security Alerts":"/alerts","Behavioral Analysis":"/behavior","Malware Detection":"/malware","Ransomware Detection":"/ransomware","File Integrity":"/fim","Threat Hunting":"/hunting","Attack Timeline":"/timeline","MITRE ATT&CK":"/attack","Threat Intelligence":"/intel","Incident Management":"/incidents","Quarantine":"/quarantine","Process Termination":"/response-process","Isolation":"/isolation"};
$("nav").querySelectorAll("[data-nav]").forEach(b=>b.onclick=()=>{if(b.dataset.nav==="Settings"){location.assign("/settings"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Audit Logs"){location.assign("/audit"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Reports"){location.assign("/reports"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Rules"){location.assign("/rules"+(token?"#token="+encodeURIComponent(token):""));return;}const p=routes[b.dataset.nav];if(p&&b.dataset.nav!==active)location.assign(p+(token?"#token="+encodeURIComponent(token):""));else if(!p)msg("Module planned","This module is not implemented yet.")});
render();if(token)work(load);else msg("Private session required","Run launch_isolation_advanced.py.");
