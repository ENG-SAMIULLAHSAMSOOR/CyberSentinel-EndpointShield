"use strict";
const $=id=>document.getElementById(id), esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icons={monitor:'<rect x="3" y="3" width="18" height="13" rx="1"/><path d="M12 16v4M7 21h10"/>',layers:'<path d="m12 2 10 6-10 6L2 8Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',target:'<circle cx="12" cy="12" r="7"/><path d="M12 1v6m0 10v6M1 12h6m10 0h6"/>',alert:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>',activity:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',gear:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M20 4l-2 2M6 18l-2 2"/>',list:'<path d="M8 5h13M8 12h13M8 19h13M3 5h1M3 12h1M3 19h1"/>',network:'<circle cx="12" cy="4" r="3"/><circle cx="4" cy="20" r="3"/><circle cx="20" cy="20" r="3"/><path d="M12 7v5m-8 5v-5h16v5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 4v3"/>',file:'<path d="M5 2h9l5 5v15H5Zm9 0v6h5M8 13h8m-8 4h8"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 3"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',box:'<rect x="3" y="6" width="18" height="15" rx="2"/><path d="M8 6V3h8v3M3 11h18"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',shield:'<path d="M12 2 21 6v7c0 5-4 8-9 10-5-2-9-5-9-10V6Z"/><path d="m8 12 3 3 5-6"/>'};
function icon(name,size=18){return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">'+(icons[name]||icons.file)+'</svg>'}
const groups=[["Overview",["Security Dashboard","grid"],["Live Activity","activity"]],["Endpoints",["Device Inventory","monitor"],["Agent Management","gear"],["Process Explorer","list"],["Network Connections","network"]],["Detection",["Security Alerts","alert"],["Behavioral Analysis","activity"],["Malware Detection","shield"],["Ransomware Detection","lock"],["File Integrity","file"]],["Investigation",["Threat Hunting","target"],["Attack Timeline","clock"],["MITRE ATT&CK","network"],["Threat Intelligence","globe"]],["Response",["Incident Management","box"],["Quarantine","shield"],["Process Termination","terminal"],["Isolation","monitor"]],["Administration",["Rules","file"],["Reports","file"],["Audit Logs","list"],["Settings","gear"]]];
const active="Quarantine";
$("nav").innerHTML=groups.map(g=>'<h3>'+esc(g[0])+'</h3>'+g.slice(1).map(([n,i])=>'<button type="button" class="'+(n===active?"active":"")+'" data-nav="'+esc(n)+'" '+(n===active?'aria-current="page"':'')+'>'+icon(i)+esc(n)+'</button>').join("")).join("");
const launchParams=new URLSearchParams(location.hash.slice(1));
let token=launchParams.get("token")||"";
// Tab-scoped and origin-scoped only; never use localStorage or log the token.
try{if(token)sessionStorage.setItem("endpointshield.quarantine.token",token);else token=sessionStorage.getItem("endpointshield.quarantine.token")||"";}catch(_){}
if(location.hash)history.replaceState(null,"",location.pathname+location.search);
const v=id=>$(id).value, escOption=(value,label)=>'<option value="'+esc(value)+'">'+esc(label)+'</option>', empty=t=>'<p class="inc-empty">'+esc(t)+'</p>';
let data=null,selected=null,preview=null,busy=false;
const msg=(t,d="")=>{$("status").textContent=t;$("statusDetail").textContent=d;};
const bytes=n=>n<1024?n+" B":n<1048576?(n/1024).toFixed(1)+" KiB":(n/1048576).toFixed(2)+" MiB";
const pretty=x=>String(x||"").replaceAll("_"," ");
async function api(payload){
 const opt={headers:{Authorization:"Bearer "+token},cache:"no-store"};
 if(payload){opt.method="POST";opt.headers["Content-Type"]="application/json";opt.body=JSON.stringify(payload);}
 const r=await fetch("/api/quarantine",opt);let p;try{p=await r.json()}catch(_){throw Error("Local API status "+r.status)}
 if(!r.ok)throw Error(p.error||"Local API status "+r.status);return p;
}
const current=()=>data?.items.find(x=>x.id===selected);
function queue(){
 const q=v("search").toLowerCase().trim(),f=v("filter");
 $("queue").innerHTML=(data?.items||[]).filter(r=>(!f||r.state===f)&&(!q||[r.name,r.case_ref,r.sha256,r.id].join(" ").toLowerCase().includes(q))).map(r=>'<button class="inc-case '+(r.id===selected?"selected":"")+'" data-id="'+esc(r.id)+'"><span class="inc-case-top">'+esc(r.id)+'<span class="q-state '+esc(r.state)+'">'+esc(pretty(r.state))+'</span></span><strong>'+esc(r.name)+'</strong><span>'+esc(r.case_ref)+' · '+bytes(r.size)+'</span></button>').join("")||empty("No matching vault records.");
 $("queue").querySelectorAll("[data-id]").forEach(b=>b.onclick=()=>{if(busy)return;selected=b.dataset.id;$("confirmRestore").checked=false;$("restoreReason").value="";queue();detail();});
}
function detail(){
 const r=current();$("itemTitle").textContent=r?.name||"Select a vault item";
 $("detail").innerHTML=r?'<div class="q-fingerprint"><span class="q-state '+esc(r.state)+'">'+esc(pretty(r.state))+'</span><p>'+esc(r.id)+' · '+bytes(r.size)+'</p><small>SHA-256</small><code>'+esc(r.sha256)+'</code><p>Incident: '+esc(r.case_ref)+'</p><p>Reason: '+esc(r.reason)+'</p><p>Updated UTC: '+esc(r.updated_at)+'</p>'+(r.recovered_name?'<p>Recovered copy: '+esc(r.recovered_name)+'</p>':'')+'</div>':empty("Select a record to inspect its metadata.");
 $("history").innerHTML=(r?.history||[]).slice().reverse().map(h=>'<article class="inc-record"><small>'+esc(h.time)+'</small><strong>'+esc(pretty(h.state))+'</strong><p>'+esc(h.reason)+'</p></article>').join("")||empty("No operation history selected.");
 controls();
}
function controls(){
 $("refresh").disabled=busy||!token;$("export").disabled=busy||!data;$("inspect").disabled=busy||!token||!v("file");$("file").disabled=busy||!token;
 $("contain").disabled=busy||!preview||preview.name!==v("file")||!$("confirmContain").checked;
 $("verify").disabled=busy||!token||!current();$("restore").disabled=busy||current()?.state!=="contained"||!$("confirmRestore").checked;
}
function render(){
 const a=data?.items||[];
 $("modeBadge").textContent=data?.lab?"ISOLATED BENIGN LAB":"PRIVATE LOCAL WORKSPACE";
 $("metrics").innerHTML=[["Staged files",data?.files.length,"cyan"],["Contained",a.filter(r=>r.state==="contained").length,"green"],["Recovered",a.filter(r=>r.state==="recovered").length,"purple"],["Needs review",a.filter(r=>["review","pending","recovery_pending"].includes(r.state)).length,"amber"],["Registered bytes",bytes(a.reduce((n,r)=>n+r.size,0)),"cyan"]].map(([l,n,c])=>'<div class="inc-metric '+c+'"><span>'+l+'</span><strong>'+ (data?esc(n):"—")+'</strong></div>').join("");
 $("staging").textContent=data?.staging||"—";$("recovered").textContent=data?.recovered||"—";
 const old=v("file");$("file").innerHTML=(data?.files||[]).map(r=>escOption(r.name,r.name+" · "+bytes(r.size))).join("")||escOption("","No eligible staged files");
 if(data?.files.some(r=>r.name===old))$("file").value=old;
 if(preview?.name!==v("file"))preview=null;
 $("fingerprint").innerHTML=preview?'<small>VERIFIED AT INSPECTION</small><code>'+esc(preview.sha256)+'</code><p>'+esc(preview.name)+' · '+bytes(preview.size)+'</p>':empty("Inspect a staged file before authorizing containment.");
 queue();detail();
}
async function load(){data=await api();render();}
async function work(fn){if(busy||!token)return;busy=true;controls();msg("Working…");try{await fn();msg("Vault workspace ready",data?.lab?"Isolated benign validation workspace":"Local managed containment only");}catch(e){msg("Operation not verified",e.message);try{await load()}catch(_){} }finally{busy=false;controls();}}
$("refresh").onclick=()=>work(async()=>{preview=null;$("confirmContain").checked=false;await load()});
$("inspect").onclick=()=>work(async()=>{preview=await api({op:"inspect",name:v("file")});$("confirmContain").checked=false;render()});
$("file").onchange=()=>{preview=null;$("confirmContain").checked=false;render();};
$("confirmContain").onchange=controls;$("confirmRestore").onchange=controls;
$("containForm").onsubmit=e=>{e.preventDefault();if(!preview||preview.name!==v("file")||!$("confirmContain").checked)return;work(async()=>{const r=await api({op:"contain",name:preview.name,sha256:preview.sha256,modified_ns:preview.modified_ns,confirm:"CONTAIN",reason:v("reason"),case_ref:v("caseRef")});selected=r.id;preview=null;$("containForm").reset();await load()});};
$("verify").onclick=()=>work(async()=>{const r=await api({op:"verify",id:selected});await load();if(r.state==="review")throw Error("Integrity requires review");});
$("restoreForm").onsubmit=e=>{e.preventDefault();if(!current()||!$("confirmRestore").checked)return;work(async()=>{await api({op:"restore",id:selected,reason:v("restoreReason"),confirm:"RESTORE"});$("restoreForm").reset();await load()});};
for(const id of ["filter","search"])$(id).oninput=queue;
$("export").onclick=()=>{if(!data)return;const url=URL.createObjectURL(new Blob([JSON.stringify({schema:1,lab:data.lab,items:data.items},null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="EndpointShield-quarantine-registry.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
const routes={"Security Dashboard":"/","Live Activity":"/activity","Device Inventory":"/inventory","Agent Management":"/agents","Process Explorer":"/processes","Network Connections":"/network","Security Alerts":"/alerts","Behavioral Analysis":"/behavior","Malware Detection":"/malware","Ransomware Detection":"/ransomware","File Integrity":"/fim","Threat Hunting":"/hunting","Attack Timeline":"/timeline","MITRE ATT&CK":"/attack","Threat Intelligence":"/intel","Incident Management":"/incidents","Quarantine":"/quarantine","Process Termination":"/response-process","Isolation":"/isolation"};
$("nav").querySelectorAll("[data-nav]").forEach(b=>b.onclick=()=>{if(b.dataset.nav==="Settings"){location.assign("/settings"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Audit Logs"){location.assign("/audit"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Reports"){location.assign("/reports"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Rules"){location.assign("/rules"+(token?"#token="+encodeURIComponent(token):""));return;}const p=routes[b.dataset.nav];if(p&&b.dataset.nav!==active)location.assign(p+(token?"#token="+encodeURIComponent(token):""));else if(!p)msg("Module planned","This module is not implemented yet.");});
render();if(token)work(load);else msg("Private session required","Run launch_quarantine.py to authenticate.");
