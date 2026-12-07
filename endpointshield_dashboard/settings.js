"use strict";
const $=id=>document.getElementById(id), esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icons={monitor:'<rect x="3" y="3" width="18" height="13" rx="1"/><path d="M12 16v4M7 21h10"/>',layers:'<path d="m12 2 10 6-10 6L2 8Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',target:'<circle cx="12" cy="12" r="7"/><path d="M12 1v6m0 10v6M1 12h6m10 0h6"/>',alert:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>',activity:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',gear:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M20 4l-2 2M6 18l-2 2"/>',list:'<path d="M8 5h13M8 12h13M8 19h13M3 5h1M3 12h1M3 19h1"/>',network:'<circle cx="12" cy="4" r="3"/><circle cx="4" cy="20" r="3"/><circle cx="20" cy="20" r="3"/><path d="M12 7v5m-8 5v-5h16v5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 4v3"/>',file:'<path d="M5 2h9l5 5v15H5Zm9 0v6h5M8 13h8m-8 4h8"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 3"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',box:'<rect x="3" y="6" width="18" height="15" rx="2"/><path d="M8 6V3h8v3M3 11h18"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',shield:'<path d="M12 2 21 6v7c0 5-4 8-9 10-5-2-9-5-9-10V6Z"/><path d="m8 12 3 3 5-6"/>'};
function icon(name,size=18){return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">'+(icons[name]||icons.file)+'</svg>'}
const groups=[["Overview",["Security Dashboard","grid"],["Live Activity","activity"]],["Endpoints",["Device Inventory","monitor"],["Agent Management","gear"],["Process Explorer","list"],["Network Connections","network"]],["Detection",["Security Alerts","alert"],["Behavioral Analysis","activity"],["Malware Detection","shield"],["Ransomware Detection","lock"],["File Integrity","file"]],["Investigation",["Threat Hunting","target"],["Attack Timeline","clock"],["MITRE ATT&CK","network"],["Threat Intelligence","globe"]],["Response",["Incident Management","box"],["Quarantine","shield"],["Process Termination","terminal"],["Isolation","monitor"]],["Administration",["Rules","file"],["Reports","file"],["Audit Logs","list"],["Settings","gear"]]];
const active="Settings";
$("nav").innerHTML=groups.map(g=>'<h3>'+esc(g[0])+'</h3>'+g.slice(1).map(([n,i])=>'<button type="button" class="'+(n===active?"active":"")+'" data-nav="'+esc(n)+'" '+(n===active?'aria-current="page"':'')+'>'+icon(i)+esc(n)+'</button>').join("")).join("");
const launchParams=new URLSearchParams(location.hash.slice(1));
let token=launchParams.get("token")||"";
// Tab-scoped and origin-scoped only; never use localStorage or log the token.
try{if(token)sessionStorage.setItem("endpointshield.settings.token",token);else token=sessionStorage.getItem("endpointshield.settings.token")||"";}catch(_){}
if(location.hash)history.replaceState(null,"",location.pathname+location.search);

const routes={"Security Dashboard":"/","Live Activity":"/activity","Device Inventory":"/inventory","Agent Management":"/agents","Process Explorer":"/processes","Network Connections":"/network","Security Alerts":"/alerts","Behavioral Analysis":"/behavior","Malware Detection":"/malware","Ransomware Detection":"/ransomware","File Integrity":"/fim","Threat Hunting":"/hunting","Attack Timeline":"/timeline","MITRE ATT&CK":"/attack","Threat Intelligence":"/intel","Incident Management":"/incidents","Quarantine":"/quarantine","Process Termination":"/response-process","Isolation":"/isolation","Rules":"/rules","Reports":"/reports","Audit Logs":"/audit","Settings":"/settings"};
const fields={cpu_review_percent:"CPU review threshold (%)",global_peer_review_count:"Global peer threshold",socket_sample_limit:"Socket sample cap",timeline_event_limit:"Timeline event cap"};
let state=null,busy=false,validated=null;
const badge=(t,good)=>'<span class="audit-badge '+(good?"good":"neutral")+'">'+esc(t)+'</span>';
const say=(a,b="")=>{$("status").textContent=a;$("detail").textContent=b};
const read=()=>Object.fromEntries(Object.keys(fields).map(k=>[k,$(k).value.trim()===""?null:Number($(k).value)]));
const write=v=>{for(const k of Object.keys(fields))$(k).value=String(v[k])};
const safe=()=>!!state&&!state.drift&&state.integrity==="verified";
const key=()=>JSON.stringify(read());
const confirm=()=>$("confirm").value==="APPLY POLICY";
const isDraft=()=>state&&Object.keys(fields).some(k=>read()[k]!==state.runtime.values[k]);
function gates(){
 for(const id of [...Object.keys(fields),"standard","enhanced","high_visibility","preview","reset","target","confirm"])$(id).disabled=busy||!safe();
 $("preview").disabled=busy||!safe()||!isDraft();
 $("apply").disabled=busy||!safe()||!confirm()||!validated||validated.key!==key()||validated.revision!==state.runtime.revision||!validated.changes.length;
 $("rollback").disabled=busy||!safe()||!confirm()||$("target").value===""||!restoreCandidate();
 $("export").disabled=busy||!safe();$("refresh").disabled=busy;
}
function changes(){
 const d=state?Object.keys(fields).filter(k=>read()[k]!==state.runtime.values[k]).map(k=>({field:k,before:state.runtime.values[k],after:read()[k]})):[];
 $("changes").innerHTML=(validated&&validated.key===key()?badge("Server validated",true):badge("Unvalidated draft",false))+(d.length?d.map(c=>'<div class="settings-diff"><span>'+esc(fields[c.field])+'</span><b>'+esc(c.before)+'</b><i>→</i><strong>'+esc(c.after)+'</strong></div>').join(""):'<p class="inc-empty">No pending policy changes.</p>');
 gates();
}
function invalidate(){validated=null;$("confirm").value="";changes()}
function restoreCandidate(){return state?.history.find(r=>String(r.revision)===$("target").value&&r.revision<state.runtime.revision&&Object.keys(fields).some(k=>r.values[k]!==state.runtime.values[k]))}
function restoreDetail(){
 const r=restoreCandidate();$("restoreDetail").innerHTML=r?'<p>Restore revision '+esc(r.revision)+'</p>'+Object.keys(fields).map(k=>'<div class="settings-diff"><span>'+esc(fields[k])+'</span><b>'+esc(state.runtime.values[k])+'</b><i>→</i><strong>'+esc(r.values[k])+'</strong></div>').join(""):'<p>No different historical revision selected.</p>';gates();
}
function render(){
 const s=state,r=s.runtime;
 $("modeBadge").textContent=s.temporary?"TEMPORARY VALIDATION POLICY":"PRIVATE LOCAL CONFIGURATION";
 $("metrics").innerHTML=[["Active revision","#"+r.revision],["Policy integrity",s.integrity==="verified"?"Verified":"Review"],["Config drift",s.drift?"Detected":"None"],["Audit integrity",s.audit.integrity],["Session uptime",s.health.uptime_seconds+"s"]].map(([k,v])=>'<div class="tl-metric"><small>'+esc(k)+'</small><strong>'+esc(v)+'</strong></div>').join("");
 $("checks").innerHTML=s.checks.map(c=>'<div class="settings-check"><span>'+esc(c.control)+'<small>Expected '+esc(c.expected)+' · Observed '+esc(c.observed)+'</small></span>'+badge(c.expected===c.observed?"Matched":"Drift",c.expected===c.observed)+'</div>').join("");
 $("integrity").innerHTML='<small>ACTIVE DIGEST</small><code>'+esc(r.sha256)+'</code><small>STORED DIGEST</small><code>'+esc(s.stored?.sha256)+'</code>';
 $("history").innerHTML=[...s.history].reverse().map(h=>'<div class="settings-revision"><b>#'+esc(h.revision)+'</b><div><strong>'+esc(h.operation)+'</strong><small>'+esc(h.time)+(h.restored_from===null?"":" · restored #"+esc(h.restored_from))+'</small><code>'+esc(h.sha256.slice(0,20))+'…</code></div>'+badge(h.revision===r.revision?"Active":"Retained",h.revision===r.revision)+'</div>').join("");
 $("target").innerHTML='<option value="">Select revision</option>'+s.history.filter(h=>h.revision<r.revision).reverse().map(h=>'<option value="'+esc(h.revision)+'">Revision '+esc(h.revision)+' — '+esc(h.operation)+'</option>').join("");$("target").value="";
 $("health").innerHTML='<table><thead><tr><th>Telemetry source</th><th>Last response</th><th>Requests</th><th>Errors</th><th>Handler latency</th><th>Last observed UTC</th></tr></thead><tbody>'+s.health.sources.map(h=>'<tr><td>'+esc(h.source)+'</td><td>'+badge(h.last_status===null?"Not sampled":h.last_status===200?"HTTP 200":"HTTP "+h.last_status,h.last_status===200)+'</td><td>'+esc(h.requests)+'</td><td>'+esc(h.errors)+'</td><td>'+esc(h.last_ms===null?"—":h.last_ms+" ms")+'</td><td>'+esc(h.last_utc)+'</td></tr>').join("")+'</tbody></table>';
 $("controls").innerHTML=Object.entries(s.controls).map(([k,v])=>'<div class="settings-check"><span>'+esc(k.replaceAll("_"," "))+'</span>'+badge(v?"Enabled":"Disabled",true)+'</div>').join("");
 $("storage").innerHTML='<div class="settings-check"><span>Timeline retained / cap</span><b>'+esc(s.timeline_retained)+' / '+esc(r.values.timeline_event_limit)+'</b></div><div class="settings-check"><span>Timeline evictions since launch</span><b>'+esc(s.timeline_evicted)+'</b></div><div class="settings-check"><span>Audit write failures</span><b>'+esc(s.audit.write_failures)+'</b></div>';
 write(r.values);validated=null;$("confirm").value="";changes();restoreDetail();
 say(s.drift?"Configuration drift or integrity issue":"Policy synchronized",s.drift?"Mutation disabled. Inspect stored revision and restart only after review.":"Active policy verified against stored revision and runtime settings.");
}
async function call(path,payload){const opts={headers:{Authorization:"Bearer "+token},cache:"no-store"};if(payload){opts.method="POST";opts.headers["Content-Type"]="application/json";opts.body=JSON.stringify(payload)}const r=await fetch(path,opts);if(!r.ok){let msg="HTTP "+r.status;try{msg=(await r.json()).error||msg}catch(_){}throw Error(msg)}return r}
async function perform(fn){if(busy)return;busy=true;gates();try{await fn()}catch(e){validated=null;$("confirm").value="";say("Operation requires review",e.message);changes()}finally{busy=false;gates()}}
function base(op){return {op,expected_revision:state.runtime.revision,expected_sha256:state.runtime.sha256}}
async function refresh(){await perform(async()=>{try{state=await(await call("/api/settings")).json();render()}catch(e){state=null;validated=null;$("metrics").textContent="";for(const id of ["checks","integrity","history","health","controls","storage"])$(id).textContent="Unavailable";throw e}})}
$("refresh").onclick=refresh;
for(const id of ["standard","enhanced","high_visibility"])$(id).onclick=()=>{if(safe()){write(state.profiles[id]);invalidate()}};
for(const k of Object.keys(fields))$(k).addEventListener("input",invalidate);
$("confirm").addEventListener("input",gates);$("target").addEventListener("change",()=>{$("confirm").value="";restoreDetail()});
$("reset").onclick=()=>{write(state.runtime.values);invalidate()};
$("preview").onclick=()=>perform(async()=>{const v=read(),p=await(await call("/api/settings",{...base("preview"),values:v})).json();validated={key:JSON.stringify(v),revision:p.base_revision,changes:p.changes};changes();say("Policy preview validated","Review the impact and type APPLY POLICY to commit.")});
$("apply").onclick=()=>{if($("apply").disabled)return;perform(async()=>{state=await(await call("/api/settings",{...base("apply"),values:read(),confirm:$("confirm").value})).json();render()})};
$("rollback").onclick=()=>{if($("rollback").disabled)return;perform(async()=>{state=await(await call("/api/settings",{...base("rollback"),target_revision:Number($("target").value),confirm:$("confirm").value})).json();render()})};
$("export").onclick=()=>perform(async()=>{const r=await call("/api/settings/export"),url=URL.createObjectURL(await r.blob()),a=document.createElement("a");a.href=url;a.download="EndpointShield-policy.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);say("Policy history exported","Keep this local configuration archive private.")});
$("nav").querySelectorAll("[data-nav]").forEach(b=>b.onclick=()=>{const p=routes[b.dataset.nav];if(p&&b.dataset.nav!==active)location.assign(p+(token?"#token="+encodeURIComponent(token):""))});
gates();if(token)refresh();else say("Private session required","Start launch_settings.py to authenticate.");
