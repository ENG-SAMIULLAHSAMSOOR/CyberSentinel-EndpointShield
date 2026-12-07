"use strict";
const $=id=>document.getElementById(id), esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icons={monitor:'<rect x="3" y="3" width="18" height="13" rx="1"/><path d="M12 16v4M7 21h10"/>',layers:'<path d="m12 2 10 6-10 6L2 8Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',target:'<circle cx="12" cy="12" r="7"/><path d="M12 1v6m0 10v6M1 12h6m10 0h6"/>',alert:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>',activity:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',gear:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M20 4l-2 2M6 18l-2 2"/>',list:'<path d="M8 5h13M8 12h13M8 19h13M3 5h1M3 12h1M3 19h1"/>',network:'<circle cx="12" cy="4" r="3"/><circle cx="4" cy="20" r="3"/><circle cx="20" cy="20" r="3"/><path d="M12 7v5m-8 5v-5h16v5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 4v3"/>',file:'<path d="M5 2h9l5 5v15H5Zm9 0v6h5M8 13h8m-8 4h8"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 3"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',box:'<rect x="3" y="6" width="18" height="15" rx="2"/><path d="M8 6V3h8v3M3 11h18"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',shield:'<path d="M12 2 21 6v7c0 5-4 8-9 10-5-2-9-5-9-10V6Z"/><path d="m8 12 3 3 5-6"/>'};
function icon(name,size=18){return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">'+(icons[name]||icons.file)+'</svg>'}
const groups=[["Overview",["Security Dashboard","grid"],["Live Activity","activity"]],["Endpoints",["Device Inventory","monitor"],["Agent Management","gear"],["Process Explorer","list"],["Network Connections","network"]],["Detection",["Security Alerts","alert"],["Behavioral Analysis","activity"],["Malware Detection","shield"],["Ransomware Detection","lock"],["File Integrity","file"]],["Investigation",["Threat Hunting","target"],["Attack Timeline","clock"],["MITRE ATT&CK","network"],["Threat Intelligence","globe"]],["Response",["Incident Management","box"],["Quarantine","shield"],["Process Termination","terminal"],["Isolation","monitor"]],["Administration",["Rules","file"],["Reports","file"],["Audit Logs","list"],["Settings","gear"]]];
const active="Process Termination";
$("nav").innerHTML=groups.map(g=>'<h3>'+esc(g[0])+'</h3>'+g.slice(1).map(([n,i])=>'<button type="button" class="'+(n===active?"active":"")+'" data-nav="'+esc(n)+'" '+(n===active?'aria-current="page"':'')+'>'+icon(i)+esc(n)+'</button>').join("")).join("");
const launchParams=new URLSearchParams(location.hash.slice(1));
let token=launchParams.get("token")||"";
// Tab-scoped and origin-scoped only; never use localStorage or log the token.
try{if(token)sessionStorage.setItem("endpointshield.response-process.token",token);else token=sessionStorage.getItem("endpointshield.response-process.token")||"";}catch(_){}
if(location.hash)history.replaceState(null,"",location.pathname+location.search);
const v=id=>$(id).value,empty=t=>'<p class="inc-empty">'+esc(t)+'</p>',pretty=x=>String(x||"").replaceAll("_"," ");
let data=null,selected=null,busy=false;
const msg=(a,b="")=>{$("status").textContent=a;$("statusDetail").textContent=b};
const current=()=>data?.children.find(x=>x.id===selected);
async function api(payload){
 const opts={headers:{Authorization:"Bearer "+token},cache:"no-store"};
 if(payload){opts.method="POST";opts.headers["Content-Type"]="application/json";opts.body=JSON.stringify(payload);}
 const r=await fetch("/api/response-process",opts);let p;try{p=await r.json()}catch(_){throw Error("Local API status "+r.status)}if(!r.ok)throw Error(p.error||"Local API status "+r.status);return p;
}
function controls(){
 $("refresh").disabled=busy||!token;$("export").disabled=busy||!data;
 $("start").disabled=busy||!token||!data||!$("confirmStart").checked||(data?.children.filter(x=>x.state==="running").length>=data?.max_children);
 $("terminate").disabled=busy||!token||!current()?.eligible||!$("confirmTerminate").checked;
}
function queue(){
 const q=v("search").trim().toLowerCase(),f=v("filter");
 $("queue").innerHTML=(data?.children||[]).filter(c=>(!f||c.state===f)&&(!q||[c.name,c.pid,c.id].join(" ").toLowerCase().includes(q))).map(c=>'<button type="button" class="inc-case '+(c.id===selected?"selected":"")+'" data-target="'+esc(c.id)+'"><span class="inc-case-top">'+esc(c.id)+'<span class="q-state '+(c.eligible?"contained":"review")+'">'+esc(pretty(c.state))+'</span></span><strong>'+esc(c.name)+'</strong><span>PID '+esc(c.pid)+' · '+esc(c.created)+'</span></button>').join("")||empty("No managed targets. Launch a safe test process to begin.");
 $("queue").querySelectorAll("[data-target]").forEach(b=>b.onclick=()=>{if(busy)return;selected=b.dataset.target;$("confirmTerminate").checked=false;$("reason").value="";queue();detail()});
}
function detail(){
 const c=current();$("targetTitle").textContent=c?c.name:"Select a managed target";
 $("detail").innerHTML=c?'<div class="rp-target"><span class="q-state '+(c.eligible?"contained":"review")+'">'+esc(pretty(c.state))+'</span><div><small>PID</small><strong>'+esc(c.pid)+'</strong></div><div><small>CREATION TIME (UTC)</small><code>'+esc(c.created)+'</code></div><div><small>RESPONSE IDENTITY</small><code>'+esc(c.id)+'</code></div><div><small>EXIT CODE</small><code>'+esc(c.exit_code)+'</code></div><p>'+ (c.eligible?"Eligible: verified managed child":"Not eligible for termination")+'</p></div>':empty("Choose a managed process to inspect its exact identity.");
 controls();
}
function events(){
 const f=v("eventFilter");
 $("events").innerHTML=(data?.events||[]).filter(e=>!f||e.operation===f).map(e=>'<article class="inc-record rp-event"><div><small>'+esc(e.time)+'</small><strong>'+esc(pretty(e.operation))+' · '+esc(pretty(e.outcome))+'</strong></div><div><span>'+esc(e.target_id)+' · PID '+esc(e.pid)+'</span><p>'+esc(e.reason)+'</p><small>'+esc(e.case_ref||"Unassigned")+(e.lab?" · LAB":"")+(data?.session!==e.session?" · Prior session":"")+'</small></div></article>').join("")||empty("No response events recorded.");
}
function render(){
 const a=data?.children||[],e=data?.events||[];
 $("modeBadge").textContent=data?.lab?"ISOLATED BENIGN VALIDATION":"MANAGED TARGETS ONLY";
 $("metrics").innerHTML=[["Managed targets",a.length,"cyan"],["Verified running",a.filter(c=>c.eligible).length,"green"],["Exited",a.filter(c=>c.state==="exited").length,"purple"],["Observed termination exits",e.filter(x=>x.operation==="terminate"&&x.outcome==="exit_observed").length,"green"],["Ledger records",e.length,"cyan"]].map(([l,n,c])=>'<div class="inc-metric '+c+'"><span>'+esc(l)+'</span><strong>'+(data?n:"—")+'</strong></div>').join("");
 queue();detail();events();
}
async function load(){data=await api();render();}
async function work(fn){if(busy||!token)return;busy=true;controls();msg("Working…");try{const outcome=await fn();msg("Response workspace ready",outcome||"Only session-owned benign child processes may be terminated.");}catch(e){msg("Operation not verified",e.message);try{await load()}catch(_){}}finally{busy=false;controls()}}
$("refresh").onclick=()=>work(async()=>{$("confirmTerminate").checked=false;await load()});
$("confirmStart").onchange=controls;$("confirmTerminate").onchange=controls;
$("start").onclick=()=>{if(!$("confirmStart").checked)return;work(async()=>{const c=await api({op:"launch",confirm:"START"});selected=c.id;$("confirmStart").checked=false;$("confirmTerminate").checked=false;await load();return "Harmless test process launched."})};
$("terminateForm").onsubmit=e=>{e.preventDefault();const c=current();if(!c?.eligible||!$("confirmTerminate").checked)return;work(async()=>{const r=await api({op:"terminate",id:c.id,pid:c.pid,created:c.created,reason:v("reason"),case_ref:v("caseRef"),confirm:"TERMINATE"});$("terminateForm").reset();await load();return r.outcome==="exit_observed"?"Managed child exit observed.":"Exit not verified; no escalation."})};
for(const i of ["search","filter"])$(i).oninput=queue;$("eventFilter").onchange=events;
$("export").onclick=()=>{if(!data)return;const url=URL.createObjectURL(new Blob([JSON.stringify({schema:1,events:data.events},null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="EndpointShield-process-response.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
const routes={"Security Dashboard":"/","Live Activity":"/activity","Device Inventory":"/inventory","Agent Management":"/agents","Process Explorer":"/processes","Network Connections":"/network","Security Alerts":"/alerts","Behavioral Analysis":"/behavior","Malware Detection":"/malware","Ransomware Detection":"/ransomware","File Integrity":"/fim","Threat Hunting":"/hunting","Attack Timeline":"/timeline","MITRE ATT&CK":"/attack","Threat Intelligence":"/intel","Incident Management":"/incidents","Quarantine":"/quarantine","Process Termination":"/response-process","Isolation":"/isolation"};
function navigate(p){location.assign(p+(token?"#token="+encodeURIComponent(token):""));}
$("inventory").onclick=()=>navigate("/processes");
$("nav").querySelectorAll("[data-nav]").forEach(b=>b.onclick=()=>{if(b.dataset.nav==="Settings"){location.assign("/settings"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Audit Logs"){location.assign("/audit"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Reports"){location.assign("/reports"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Rules"){location.assign("/rules"+(token?"#token="+encodeURIComponent(token):""));return;}const p=routes[b.dataset.nav];if(p&&b.dataset.nav!==active)navigate(p);else if(!p)msg("Module planned","This module is not implemented yet.")});
render();if(token)work(load);else msg("Private session required","Run launch_process_response.py to authenticate.");
