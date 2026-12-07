"use strict";
const $=id=>document.getElementById(id), esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icons={monitor:'<rect x="3" y="3" width="18" height="13" rx="1"/><path d="M12 16v4M7 21h10"/>',layers:'<path d="m12 2 10 6-10 6L2 8Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',target:'<circle cx="12" cy="12" r="7"/><path d="M12 1v6m0 10v6M1 12h6m10 0h6"/>',alert:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>',activity:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',gear:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M20 4l-2 2M6 18l-2 2"/>',list:'<path d="M8 5h13M8 12h13M8 19h13M3 5h1M3 12h1M3 19h1"/>',network:'<circle cx="12" cy="4" r="3"/><circle cx="4" cy="20" r="3"/><circle cx="20" cy="20" r="3"/><path d="M12 7v5m-8 5v-5h16v5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 4v3"/>',file:'<path d="M5 2h9l5 5v15H5Zm9 0v6h5M8 13h8m-8 4h8"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 3"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',box:'<rect x="3" y="6" width="18" height="15" rx="2"/><path d="M8 6V3h8v3M3 11h18"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',shield:'<path d="M12 2 21 6v7c0 5-4 8-9 10-5-2-9-5-9-10V6Z"/><path d="m8 12 3 3 5-6"/>'};
function icon(name,size=18){return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">'+(icons[name]||icons.file)+'</svg>'}
const groups=[["Overview",["Security Dashboard","grid"],["Live Activity","activity"]],["Endpoints",["Device Inventory","monitor"],["Agent Management","gear"],["Process Explorer","list"],["Network Connections","network"]],["Detection",["Security Alerts","alert"],["Behavioral Analysis","activity"],["Malware Detection","shield"],["Ransomware Detection","lock"],["File Integrity","file"]],["Investigation",["Threat Hunting","target"],["Attack Timeline","clock"],["MITRE ATT&CK","network"],["Threat Intelligence","globe"]],["Response",["Incident Management","box"],["Quarantine","shield"],["Process Termination","terminal"],["Isolation","monitor"]],["Administration",["Rules","file"],["Reports","file"],["Audit Logs","list"],["Settings","gear"]]];
const active="Audit Logs";
$("nav").innerHTML=groups.map(g=>'<h3>'+esc(g[0])+'</h3>'+g.slice(1).map(([n,i])=>'<button type="button" class="'+(n===active?"active":"")+'" data-nav="'+esc(n)+'" '+(n===active?'aria-current="page"':'')+'>'+icon(i)+esc(n)+'</button>').join("")).join("");
const launchParams=new URLSearchParams(location.hash.slice(1));
let token=launchParams.get("token")||"";
// Tab-scoped and origin-scoped only; never use localStorage or log the token.
try{if(token)sessionStorage.setItem("endpointshield.audit.token",token);else token=sessionStorage.getItem("endpointshield.audit.token")||"";}catch(_){}
if(location.hash)history.replaceState(null,"",location.pathname+location.search);

const routes={"Security Dashboard":"/","Live Activity":"/activity","Device Inventory":"/inventory","Agent Management":"/agents","Process Explorer":"/processes","Network Connections":"/network","Security Alerts":"/alerts","Behavioral Analysis":"/behavior","Malware Detection":"/malware","Ransomware Detection":"/ransomware","File Integrity":"/fim","Threat Hunting":"/hunting","Attack Timeline":"/timeline","MITRE ATT&CK":"/attack","Threat Intelligence":"/intel","Incident Management":"/incidents","Quarantine":"/quarantine","Process Termination":"/response-process","Isolation":"/isolation","Rules":"/rules","Reports":"/reports","Audit Logs":"/audit"};
let chain=null,historical=[],sources=[],selected=null,busy=false;
const say=(a,b)=>{$("status").textContent=a;$("detail").textContent=b};
const rows=()=>Array.isArray(chain?.events)?chain.events.filter(r=>r&&typeof r==="object"&&!Array.isArray(r)):[];
const historicalRows=()=>historical.map(r=>({...r,origin:"history"}));
const ledgerRows=()=>rows().map(r=>({...r,origin:"chain"}));
const badge=x=>'<span class="audit-badge '+(x==="accepted"||x==="verified"?"good":x==="rejected"||x==="error"||x==="invalid"||x==="unavailable"?"bad":"neutral")+'">'+esc(x)+'</span>';
function metrics(){
 const a=rows(), n=a.filter(r=>r.status>=400).length;
 $("metrics").innerHTML=[["Retained events",a.length],["Rejected / error",n],["Observed modules",new Set(a.map(r=>r.module)).size],["Chain integrity",chain?.integrity||"—"],["Write failures",chain?.write_failures??"—"]].map(([k,v])=>'<div class="tl-metric"><small>'+esc(k)+'</small><strong>'+esc(v)+'</strong></div>').join("");
}
function renderChart(){
 const buckets={};for(const r of rows()){const h=String(r.time||"").slice(0,13);if(!/^\d{4}-\d\d-\d\dT\d\d$/.test(h))continue;const b=buckets[h]??={accepted:0,rejected:0,error:0};if(Object.hasOwn(b,r.outcome))b[r.outcome]++}
 const data=Object.entries(buckets).sort(([a],[b])=>a.localeCompare(b)).slice(-12), max=Math.max(1,...data.map(([_,b])=>b.accepted+b.rejected+b.error));
 $("timeline").innerHTML=data.length?data.map(([h,b])=>'<div class="audit-bar"><span>'+esc(h.replace("T"," ") + ":00")+'</span><div class="audit-track">'+["accepted","rejected","error"].map(k=>'<i class="'+k+'" style="width:'+100*b[k]/max+'%" title="'+k+': '+b[k]+'"></i>').join("")+'</div><b>'+(b.accepted+b.rejected+b.error)+'</b></div>').join(""):'<p class="inc-empty">No retained HTTP events yet.</p>';
}
function renderChain(){
 $("chain").innerHTML=badge(chain?.integrity||"unavailable")+'<dl><dt>Retained sequence starts after</dt><dd>'+esc(chain?.anchor?.seq)+'</dd><dt>Anchor SHA-256</dt><dd class="audit-hash">'+esc(chain?.anchor?.sha256)+'</dd><dt>Head sequence</dt><dd>'+esc(chain?.head?.seq)+'</dd><dt>Head SHA-256</dt><dd class="audit-hash">'+esc(chain?.head?.sha256)+'</dd><dt>Retention capacity</dt><dd>'+esc(chain?.retention_limit)+'</dd></dl>';
 $("export").disabled=busy||chain?.integrity!=="verified";
}
function inspect(r){
 selected=r;$("inspector").innerHTML=r?'<div class="eyebrow">SELECTED RECORD</div><h3>'+esc(r.module)+' / '+esc(r.operation)+'</h3>'+badge(r.outcome)+'<dl>'+[["Source",r.origin==="chain"?"HTTP ledger":"Unsealed module history"],["UTC",r.time],["Sequence",r.seq],["HTTP status",r.status],["Actor",r.actor],["Session",r.session],["Target",r.target||"—"],["Case reference",r.case_ref||"—"],["Module scope",r.scope],["Previous SHA-256",r.previous_sha256],["Record SHA-256",r.sha256]].map(([k,v])=>'<dt>'+esc(k)+'</dt><dd>'+esc(v)+'</dd>').join("")+'</dl>':'<h3>Record inspector</h3><p>Select a row to examine its provenance and correlation fields.</p>';
}
function render(){
 const mode=$("scope").value, m=$("module").value,o=$("outcome").value,q=$("search").value.trim().toLowerCase();
 const all=[...(mode!=="history"?ledgerRows():[]),...(mode!=="chain"?historicalRows():[])].filter(r=>(!m||r.module===m)&&(!o||r.outcome===o)&&(!q||[r.seq,r.time,r.module,r.operation,r.target,r.case_ref,r.session,r.actor,r.sha256].some(x=>String(x??"").toLowerCase().includes(q)))).sort((a,b)=>String(b.time).localeCompare(String(a.time)));
 $("count").textContent=all.length+" matching records · newest first";
 $("records").innerHTML=all.length?'<table><thead><tr><th>UTC / source</th><th>Module / operation</th><th>Outcome</th><th>Reference</th></tr></thead><tbody>'+all.slice(0,300).map((r,i)=>'<tr><td><button class="audit-row" data-i="'+i+'">'+esc(r.time)+'<small>'+esc(r.origin==="chain"?"HTTP #"+r.seq:"Module history")+'</small></button></td><td>'+esc(r.module)+'<small>'+esc(r.operation)+'</small></td><td>'+badge(r.outcome)+'<small>'+esc(r.status??"")+'</small></td><td>'+esc(r.case_ref||r.target||"—")+'</td></tr>').join("")+'</tbody></table>'+(all.length>300?'<p>Showing first 300. Narrow the filters to inspect older records.</p>':''):'<p class="inc-empty">No matching records.</p>';
 $("records").querySelectorAll("[data-i]").forEach(b=>b.onclick=()=>inspect(all[Number(b.dataset.i)]));inspect(null);
}
async function api(path){const r=await fetch(path,{headers:{Authorization:"Bearer "+token},cache:"no-store"});if(!r.ok)throw Error("API status "+r.status);return r}
async function load(){if(busy)return;busy=true;$("refresh").disabled=true;$("export").disabled=true;try{const d=await(await api("/api/audit")).json();chain=d.chain;historical=d.history.events;sources=d.history.sources;
 $("modeBadge").textContent=chain.temporary?"TEMPORARY VALIDATION LEDGER":"PRIVATE LOCAL LEDGER";
 const m=$("module").value;$("module").innerHTML='<option value="">All modules</option>'+[...new Set([...rows(),...historical].map(r=>r.module))].sort().map(x=>'<option>'+esc(x)+'</option>').join("");$("module").value=m;
 $("sources").innerHTML=sources.map(r=>'<div class="audit-source"><div><b>'+esc(r.module)+'</b><small>'+esc(r.scope)+'</small></div><span>'+esc(r.count)+' records</span>'+badge(r.status)+'</div>').join("");
 metrics();renderChart();render();say(chain.integrity==="verified"?"Retained chain verified":"Audit requires review",chain.write_failures+" observed write failures this session. Historical source excerpts are separate.");
 }catch(e){chain=null;historical=[];sources=[];metrics();renderChart();render();$("sources").textContent="Source coverage unavailable.";say("Audit unavailable",e.message+" — use the private launcher URL.");}finally{busy=false;$("refresh").disabled=false;renderChain()}}
$("refresh").onclick=load;$("export").onclick=async()=>{try{const r=await api("/api/audit/export"),blob=await r.blob(),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="EndpointShield-audit.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);await load()}catch(e){say("Export unavailable",e.message)}};
for(const id of ["scope","module","outcome","search"])$(id).addEventListener(id==="search"?"input":"change",render);
$("nav").querySelectorAll("[data-nav]").forEach(b=>b.onclick=()=>{if(b.dataset.nav==="Settings"){location.assign("/settings"+(token?"#token="+encodeURIComponent(token):""));return;}const p=routes[b.dataset.nav];if(p&&b.dataset.nav!==active)location.assign(p+(token?"#token="+encodeURIComponent(token):""));else if(!p)say("Module planned","Not implemented yet.")});
$("export").disabled=true;if(token)load();else say("Private session required","Start launch_audit.py to authenticate.");
