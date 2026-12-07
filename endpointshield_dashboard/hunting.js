"use strict";
const $=id=>document.getElementById(id), esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icons={monitor:'<rect x="3" y="3" width="18" height="13" rx="1"/><path d="M12 16v4M7 21h10"/>',layers:'<path d="m12 2 10 6-10 6L2 8Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',target:'<circle cx="12" cy="12" r="7"/><path d="M12 1v6m0 10v6M1 12h6m10 0h6"/>',alert:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>',activity:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',gear:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M20 4l-2 2M6 18l-2 2"/>',list:'<path d="M8 5h13M8 12h13M8 19h13M3 5h1M3 12h1M3 19h1"/>',network:'<circle cx="12" cy="4" r="3"/><circle cx="4" cy="20" r="3"/><circle cx="20" cy="20" r="3"/><path d="M12 7v5m-8 5v-5h16v5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 4v3"/>',file:'<path d="M5 2h9l5 5v15H5Zm9 0v6h5M8 13h8m-8 4h8"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 3"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',box:'<rect x="3" y="6" width="18" height="15" rx="2"/><path d="M8 6V3h8v3M3 11h18"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',shield:'<path d="M12 2 21 6v7c0 5-4 8-9 10-5-2-9-5-9-10V6Z"/><path d="m8 12 3 3 5-6"/>'};
function icon(name,size=18){return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">'+(icons[name]||icons.file)+'</svg>'}
const groups=[["Overview",["Security Dashboard","grid"],["Live Activity","activity"]],["Endpoints",["Device Inventory","monitor"],["Agent Management","gear"],["Process Explorer","list"],["Network Connections","network"]],["Detection",["Security Alerts","alert"],["Behavioral Analysis","activity"],["Malware Detection","shield"],["Ransomware Detection","lock"],["File Integrity","file"]],["Investigation",["Threat Hunting","target"],["Attack Timeline","clock"],["MITRE ATT&CK","network"],["Threat Intelligence","globe"]],["Response",["Incident Management","box"],["Quarantine","shield"],["Process Termination","terminal"],["Isolation","monitor"]],["Administration",["Rules","file"],["Reports","file"],["Audit Logs","list"],["Settings","gear"]]];
const active="Threat Hunting";
$("nav").innerHTML=groups.map(g=>'<h3>'+esc(g[0])+'</h3>'+g.slice(1).map(([n,i])=>'<button type="button" class="'+(n===active?"active":"")+'" data-nav="'+esc(n)+'" '+(n===active?'aria-current="page"':'')+'>'+icon(i)+esc(n)+'</button>').join("")).join("");
let token=new URLSearchParams(location.hash.slice(1)).get("token")||"";
if(location.hash)history.replaceState(null,"",location.pathname+location.search);
const hunts=[
 ["all","All telemetry","Complete sampled process and socket inventory."],
 ["shell","Shell processes","Command and scripting hosts; ordinary administrative use is common."],
 ["global_peer","Global peers","Remote address classified as globally routable; not a reputation verdict."],
 ["wildcard_listener","Wildcard listeners","TCP listeners bound to an unspecified address; firewall reachability is unknown."],
 ["loopback_listener","Loopback listeners","TCP listeners bound to loopback; useful for validating local telemetry."],
 ["shell_socket","Shell-associated sockets","Candidate PID/name match to a sampled shell process."],
 ["office_shell","Office → shell","Sampled parent association to an Office executable; requires investigation."]
];
const p=(pid,name,tags=[],parent=null)=>({kind:"process",pid,name,tags,parent,association:parent?"Sampled association":"Not sampled",created:"2026-12-06T09:20:00Z"});
const ep=(ip,port,scope)=>({ip,port,scope});
const s=(pid,name,local,remote,state,tags)=>({kind:"socket",pid,name,local,remote,state,tags,protocol:"TCP",association:"Candidate PID/name match"});
const demo={source:"synthetic_hunt_fixture",mode:"demo",captured_at:"2026-12-06T09:24:00Z",hostname:"DEMO-ENDPOINT",process_count:7,process_skipped:0,process_truncated:false,socket_count:6,socket_available:true,socket_truncated:false,rows:[
 p(100,"explorer.exe"),{...p(200,"powershell.exe",["shell"],"explorer.exe"),ppid:100},p(300,"excel.exe"),{...p(400,"cmd.exe",["shell","office_shell"],"excel.exe"),ppid:300},p(500,"browser.exe"),p(600,"python.exe"),p(700,"service.exe"),
 s(600,"python.exe",ep("127.0.0.1",8783,"Loopback"),null,"LISTEN",["loopback_listener"]),s(700,"service.exe",ep("0.0.0.0",8080,"Unspecified"),null,"LISTEN",["wildcard_listener"]),
 s(500,"browser.exe",ep("10.0.0.12",50422,"Non-global"),ep("8.8.8.8",443,"Global"),"ESTABLISHED",["global_peer"]),s(200,"powershell.exe",ep("127.0.0.1",50440,"Loopback"),ep("127.0.0.1",8783,"Loopback"),"ESTABLISHED",["shell_socket"]),s(400,"cmd.exe",ep("10.0.0.12",50800,"Non-global"),ep("1.1.1.1",443,"Global"),"ESTABLISHED",["shell_socket","global_peer"]),s(600,"python.exe",ep("127.0.0.1",9001,"Loopback"),null,"LISTEN",["loopback_listener"])
]};
let live=false,payload=demo,historyRows=[],selected=null,hunt="all",error="",busy=false,generation=0,autoTimer=null,pins=[],historical=false;
const notesByMode={demo:{pins:[],note:""},live:{pins:[],note:""}};
const label=id=>hunts.find(h=>h[0]===id)?.[1]||id;
const all=()=>payload?.rows||[];
const count=id=>all().filter(r=>id==="all"||r.tags.includes(id)).length;
const address=e=>e?(e.ip.includes(":")?"["+e.ip+"]":e.ip)+":"+e.port:"—";
const stamp=x=>x?x.replace("T"," ").replace(/(?:Z|\+00:00)$/," UTC"):"—";
const priority=r=>r.tags.includes("office_shell")||r.tags.includes("shell_socket")&&r.tags.includes("global_peer")?"review":r.tags.length?"context":"inventory";
const levelText={review:"Review",context:"Context",inventory:"Inventory"};
const val=(id,fallback)=>$(id).value||fallback;
function matches(r,term,field){
 if(!term)return true;
 const exact=x=>x!=null&&String(x).toLowerCase()===term;
 if(field==="pid")return exact(r.pid);
 if(field==="ip")return exact(r.local?.ip)||exact(r.remote?.ip);
 if(field==="port")return exact(r.local?.port)||exact(r.remote?.port);
 if(field==="name"||field==="parent")return String(r[field]||"").toLowerCase().includes(term);
 return [r.name,r.pid,r.parent,r.ppid,r.protocol,r.state,address(r.local),address(r.remote),r.association,...r.tags,...r.tags.map(label)].join(" ").toLowerCase().includes(term);
}
function filtered(){
 const term=val("search","").trim().toLowerCase(),field=val("field","all"),kind=val("kind","all"),lev=val("priority","all");
 const result=all().map((r,i)=>({r,i})).filter(({r})=>(hunt==="all"||r.tags.includes(hunt))&&(kind==="all"||kind===r.kind)&&(lev==="all"||lev===priority(r))&&matches(r,term,field));
 const rank={review:0,context:1,inventory:2};
 return result.sort((a,b)=>val("order","priority")==="pid"?(a.r.pid??Infinity)-(b.r.pid??Infinity):rank[priority(a.r)]-rank[priority(b.r)]||a.i-b.i);
}
const badge=(r)=>'<span class="level '+priority(r)+'"><i></i>'+levelText[priority(r)]+'</span>';
function linkedProcess(r){
 if(r.kind==="process")return r;
 if(r.association!=="Candidate PID/name match"||r.pid==null||!r.name)return null;
 return all().find(p=>p.kind==="process"&&p.pid===r.pid&&String(p.name).toLowerCase()===String(r.name).toLowerCase())||null;
}
function graph(){
 const r=all()[selected];
 $("graphFlag").textContent=r?priority(r)==="review"?"REVIEW LEAD":"SAMPLED CONTEXT":"NO OBSERVATION";
 if(!r){$("graph").innerHTML='<div class="graph-empty">Select a record to explore its observed relationships.</div>';$("graphNote").textContent="No relationship inferred.";return;}
 const p=linkedProcess(r);
 const parent=p&&p.association==="Sampled association"&&p.parent&&p.ppid!=null?all().find(x=>x.kind==="process"&&x.pid===p.ppid&&x.name===p.parent):null;
 const sockets=p?all().filter(x=>x.kind==="socket"&&linkedProcess(x)===p):r.kind==="socket"?[r]:[];
 const node=(x,sub,style,title)=>{const i=all().indexOf(x);return '<button class="graph-node '+style+'" data-node="'+i+'">'+icon(x.kind==="socket"?"network":"terminal",19)+'<span><small>'+esc(sub)+'</small><strong>'+esc(title||x.name||"Unknown owner")+'</strong><em>'+esc(x.kind==="socket"?x.protocol+" / "+x.state:"PID "+x.pid)+'</em></span></button>';};
 $("graph").innerHTML='<div class="graph-field"><div class="graph-column"><div class="graph-caption">PARENT CONTEXT</div>'+(parent?node(parent,"SAMPLED PARENT","parent"):'<div class="graph-missing">No sampled parent</div>')+'</div><div class="graph-link '+(parent?"solid":"dashed")+'"></div><div class="graph-column focus-column"><div class="graph-caption">FOCAL OBSERVATION</div>'+node(p||r,p?"PROCESS":"SOCKET","focus")+'<span class="graph-tag">'+esc(p?"PID / process identity":"Owner unverified")+'</span></div><div class="graph-link '+(sockets.length&&p?"candidate":"dashed")+'"></div><div class="graph-column"><div class="graph-caption">NETWORK CONTEXT</div>'+(sockets.length?sockets.slice(0,4).map(x=>node(x,x.remote?"REMOTE PEER":"LOCAL ENDPOINT","socket",address(x.remote||x.local))).join(""):'<div class="graph-missing">No matching sampled sockets</div>')+(sockets.length>4?'<small>+'+(sockets.length-4)+' additional sampled sockets</small>':'')+'</div></div>';
 $("graph").querySelectorAll("[data-node]").forEach(b=>b.onclick=()=>{const i=Number(b.dataset.node);if(!filtered().some(x=>x.i===i)){resetFilters();}selected=i;render();});
 $("graphNote").textContent="Parent relationships use the sampled parent state. Socket links are candidate PID/name matches across sequential captures, not proof of ownership or malicious traffic.";
}
function inspect(){
 const r=all()[selected];$("pin").disabled=!r;
 if(!r){$("inspector").innerHTML='<p>Select an observation to review source evidence.</p>';graph();return;}
 const fields=[["Process",r.name],["PID",r.pid],["Source",r.kind],["Association",r.association],...(r.kind==="process"?[["Created",stamp(r.created)],["Parent",r.parent],["Parent PID",r.ppid]]:[["Protocol / state",r.protocol+" / "+r.state],["Local endpoint",address(r.local)],["Remote endpoint",address(r.remote)],["Remote scope",r.remote?.scope]])];
 $("inspector").innerHTML='<div class="subject">'+esc(r.name||"Unknown owner")+'</div>'+badge(r)+fields.map(([k,v])=>'<div class="hunt-kv"><small>'+esc(k)+'</small><b>'+esc(v)+'</b></div>').join("")+'<div class="tagline2">'+r.tags.map(t=>'<span>'+esc(label(t))+'</span>').join("")+'</div><p>Review levels are contextual prioritization, not severity or a malicious verdict.</p>';graph();
}
function table(){
 const list=filtered();if(!list.some(x=>x.i===selected))selected=list[0]?.i??null;
 $("resultCount").textContent=list.length+" / "+all().length+" records";
 $("huntTitle").textContent=label(hunt);$("hypothesis").textContent=hunts.find(h=>h[0]===hunt)[2];
 $("querySummary").textContent="HUNT "+label(hunt)+"  /  SOURCE "+val("kind","all")+"  /  FIELD "+val("field","all")+"  /  REVIEW "+val("priority","all")+(val("search","")?"  /  MATCH "+val("search",""):"");
 $("rows").innerHTML=list.map(({r,i})=>'<tr class="'+(i===selected?"chosen":"")+'"><td>'+badge(r)+'</td><td><button class="rowpick" data-i="'+i+'">'+esc(r.kind.toUpperCase())+' · '+esc(r.pid)+'</button></td><td>'+esc(r.name)+'</td><td>'+esc(r.kind==="process"?"Parent: "+(r.parent||"unresolved"):r.protocol+" "+r.state+" · "+address(r.remote||r.local))+'</td><td>'+r.tags.map(t=>'<span class="hunt-tag">'+esc(label(t))+'</span>').join(" ")+'</td></tr>').join("")||'<tr><td colspan="5">No matching sampled records.</td></tr>';
 $("rows").querySelectorAll("[data-i]").forEach(b=>b.onclick=()=>{selected=Number(b.dataset.i);table();});inspect();
}
function renderPins(){
 $("pins").innerHTML=pins.length?pins.map((p,i)=>'<div class="pinned"><div>'+badge(p.record)+' <b>'+esc(p.record.name||"Unknown")+'</b><small>'+esc(p.record.kind+" · PID "+(p.record.pid??"unknown")+" · "+stamp(p.capture))+'</small></div><button class="outline" data-unpin="'+i+'">Remove</button></div>').join(""):'<div class="empty-hunt">Select an observation and pin evidence to begin your analyst collection.</div>';
 $("pins").querySelectorAll("[data-unpin]").forEach(b=>b.onclick=()=>{pins.splice(Number(b.dataset.unpin),1);renderPins();});
}
function renderHistory(){
 const items=live?historyRows:[];
 const max=Math.max(1,...items.map(x=>x.matched));
 $("trend").innerHTML=items.length?'<div class="trend-bars">'+items.slice().reverse().map(x=>'<div><b>'+x.matched+'</b><i style="height:'+Math.max(3,100*x.matched/max)+'%"></i><small>'+esc(stamp(x.captured_at).slice(11,19))+'</small></div>').join("")+'</div><small>Matched observations per capture · counts may overlap across captures</small>':'<div class="empty-hunt">Live captures will appear here. Demo values are not recorded.</div>';
 $("journal").innerHTML=items.map((x,i)=>'<button class="journalrow '+(payload===x.data?"current":"")+'" data-capture="'+i+'"><time>'+esc(stamp(x.captured_at))+'</time><span>'+esc(x.process_count)+' proc · '+esc(x.socket_count)+' sockets</span><b>'+esc(x.matched)+' matches</b></button>').join("");
 $("journal").querySelectorAll("[data-capture]").forEach(b=>b.onclick=()=>{const i=Number(b.dataset.capture);payload=historyRows[i].data;historical=i!==0;selected=null;render();});
 $("latest").disabled=!live||!items.length||!historical;
}
function render(){
 $("modeBadge").textContent=live?historical?"LIVE · HISTORICAL CAPTURE":"LIVE · READ ONLY":"SYNTHETIC DEMO";$("mode").textContent=live?"Demo mode":"Live mode";
 $("refresh").disabled=!live||busy;$("auto").disabled=!live;$("auto").textContent=autoTimer?"Auto capture: 15s":"Auto capture: off";$("export").disabled=!payload;
 $("status").textContent=error?"Capture unavailable":busy?"Collecting local telemetry":historical?"Inspecting retained capture":payload?"Hunt evidence ready":"No live capture";
 $("health").textContent=error||(!payload?"Start a capture.":live?("Process skips "+payload.process_skipped+" · Socket visibility "+(payload.socket_available?"available":"unavailable")+(payload.process_truncated||payload.socket_truncated?" · Sample truncated":"")+". Sequential snapshots; associations are candidates."):"Illustrative fixture only; switch to Live mode for actual local evidence.");
 $("captured").textContent=payload?payload.hostname+" · "+stamp(payload.captured_at):"—";
 const metrics=[["Processes",payload?.process_count,"Sampled inventory","monitor","cyan"],["Network sockets",payload?.socket_count,"INET snapshot","network","cyan"],["Review leads",payload?all().filter(r=>priority(r)==="review").length:null,"Contextual prioritization","alert","amber"],["Tagged records",payload?all().filter(r=>r.tags.length).length:null,"At least one hypothesis","target","violet"],["Capture journal",live?historyRows.length:0,"Retained snapshots","clock","green"]];
 $("metrics").innerHTML=metrics.map(([k,v,d,i,c])=>'<div class="hunt-metric '+c+'"><div>'+icon(i,22)+'<small>'+esc(k)+'</small></div><strong>'+esc(v)+'</strong><em>'+esc(d)+'</em></div>').join("");
 $("catalog").innerHTML=hunts.map(([id,title,desc],i)=>'<button class="hunt-card '+(id===hunt?"active":"")+'" data-hunt="'+id+'"><small class="play-id">H-'+String(i).padStart(2,"0")+'</small><span>'+esc(title)+'</span><b>'+esc(payload?count(id):null)+'</b><small class="play-desc">'+esc(desc)+'</small></button>').join("");
 $("catalog").querySelectorAll("[data-hunt]").forEach(b=>b.onclick=()=>{hunt=b.dataset.hunt;selected=null;render();});
 const max=Math.max(1,...hunts.slice(1).map(h=>count(h[0])));
 $("bars").innerHTML=hunts.slice(1).map(([id,title])=>'<div class="hunt-bar"><div><span>'+esc(title)+'</span><b>'+esc(payload?count(id):null)+'</b></div><div class="track"><i style="width:'+100*count(id)/max+'%"></i></div></div>').join("");
 $("coverage").innerHTML='<div class="coverage-panel"><h3>Collection confidence</h3><div>Process inventory <b>'+esc(payload?payload.process_truncated?"Truncated":payload.process_skipped?"Partial sample":"Sampled":"—")+'</b></div><div>Socket inventory <b>'+esc(payload?payload.socket_available?payload.socket_truncated?"Truncated":"Sampled":"Unavailable":"—")+'</b></div><div>Capture latency <b>'+esc(payload?.collection_ms!=null?payload.collection_ms+" ms":"—")+'</b></div><small>Coverage is not a guarantee of complete endpoint visibility.</small></div>';
 table();renderHistory();renderPins();
}
function resetFilters(){hunt="all";$("search").value="";$("kind").value="all";$("field").value="all";$("priority").value="all";$("order").value="priority";}
async function capture(){
 if(!live||busy)return;
 const g=generation;busy=true;error="";render();
 try{
  const r=await fetch("/api/hunting",{headers:{Authorization:"Bearer "+token},cache:"no-store"});
  if(!r.ok)throw Error("Local capture unavailable ("+r.status+").");
  const data=await r.json();if(g!==generation)return;
  if(data.source!=="local_hunt_snapshot"||!Array.isArray(data.rows))throw Error("Invalid capture response.");
  historyRows.unshift({captured_at:data.captured_at,process_count:data.process_count,socket_count:data.socket_count,matched:data.rows.filter(r=>r.tags.length).length,data});historyRows=historyRows.slice(0,12);
  if(!historical){payload=data;selected=null;}else if(!historyRows.some(x=>x.data===payload)){historical=false;payload=data;selected=null;}
 }catch(e){if(g===generation){error=String(e.message||e);if(!historical){payload=null;selected=null;}}}
 finally{if(g===generation){busy=false;render();}}
}
function stopAuto(){if(autoTimer){clearInterval(autoTimer);autoTimer=null;}}
$("mode").onclick=()=>{generation++;stopAuto();notesByMode[live?"live":"demo"]={pins,note:val("note","")};live=!live;busy=false;error="";payload=live?null:demo;historical=false;selected=null;const saved=notesByMode[live?"live":"demo"];pins=saved.pins;$("note").value=saved.note;resetFilters();render();if(live)capture();};
$("refresh").onclick=()=>{historical=false;capture();};$("auto").onclick=()=>{if(!live)return;if(autoTimer)stopAuto();else autoTimer=setInterval(capture,15000);render();};
$("latest").onclick=()=>{if(historyRows[0]){payload=historyRows[0].data;historical=false;selected=null;render();}};
$("search").oninput=table;for(const id of ["kind","field","priority","order"])$(id).onchange=table;
$("clear").onclick=()=>{resetFilters();selected=null;render();};
$("pin").onclick=()=>{const r=all()[selected];if(!r||pins.length>=50)return;if(!pins.some(p=>p.capture===payload.captured_at&&p.index===selected)){pins.push({capture:payload.captured_at,index:selected,record:r});renderPins();}};
$("export").onclick=()=>{if(!payload)return;const data={capture:payload,hypothesis:hunt,query:val("search",""),query_field:val("field","all"),record_type:val("kind","all"),review_level:val("priority","all"),matches:filtered().map(x=>x.r),journal:live?historyRows.map(({data,...summary})=>summary):[],pinned:pins,analyst_note:val("note","").slice(0,2000),note:"Private local evidence; candidate associations only."};const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="endpointshield-hunt-"+(live?"live":"demo")+".json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
$("nav").querySelectorAll("[data-nav]").forEach(b=>b.onclick=()=>{if(b.dataset.nav==="Settings"){location.assign("/settings"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Audit Logs"){location.assign("/audit"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Reports"){location.assign("/reports"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Rules"){location.assign("/rules"+(token?"#token="+encodeURIComponent(token):""));return;}const n=b.dataset.nav;if(n===active)return;const path={"Security Dashboard":"/","Live Activity":"/activity","Device Inventory":"/inventory","Agent Management":"/agents","Process Explorer":"/processes","Network Connections":"/network","Security Alerts":"/alerts","Behavioral Analysis":"/behavior","Malware Detection":"/malware","Ransomware Detection":"/ransomware","File Integrity":"/fim","Threat Hunting":"/hunting","Attack Timeline":"/timeline","MITRE ATT&CK":"/attack","Threat Intelligence":"/intel","Incident Management":"/incidents","Quarantine":"/quarantine","Process Termination":"/response-process","Isolation":"/isolation"}[n];if(path){location.assign(path+(token?"#token="+encodeURIComponent(token):""));return;}$("drawerTitle").textContent=n;$("drawerContent").textContent="Planned module. No action executed.";$("drawer").showModal();});$("close").onclick=()=>$("drawer").close();render();
