"use strict";
const $=id=>document.getElementById(id), esc=x=>String(x??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icons={monitor:'<rect x="3" y="3" width="18" height="13" rx="1"/><path d="M12 16v4M7 21h10"/>',layers:'<path d="m12 2 10 6-10 6L2 8Zm-10 10 10 6 10-6M2 16l10 6 10-6"/>',target:'<circle cx="12" cy="12" r="7"/><path d="M12 1v6m0 10v6M1 12h6m10 0h6"/>',alert:'<path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3v1"/>',activity:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',gear:'<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2 2m12 12 2 2M20 4l-2 2M6 18l-2 2"/>',list:'<path d="M8 5h13M8 12h13M8 19h13M3 5h1M3 12h1M3 19h1"/>',network:'<circle cx="12" cy="4" r="3"/><circle cx="4" cy="20" r="3"/><circle cx="20" cy="20" r="3"/><path d="M12 7v5m-8 5v-5h16v5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4m-4 4v3"/>',file:'<path d="M5 2h9l5 5v15H5Zm9 0v6h5M8 13h8m-8 4h8"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 3"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',search:'<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',box:'<rect x="3" y="6" width="18" height="15" rx="2"/><path d="M8 6V3h8v3M3 11h18"/>',terminal:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3m6 0h4"/>',shield:'<path d="M12 2 21 6v7c0 5-4 8-9 10-5-2-9-5-9-10V6Z"/><path d="m8 12 3 3 5-6"/>'};
function icon(name,size=18){return '<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">'+(icons[name]||icons.file)+'</svg>'}
const groups=[["Overview",["Security Dashboard","grid"],["Live Activity","activity"]],["Endpoints",["Device Inventory","monitor"],["Agent Management","gear"],["Process Explorer","list"],["Network Connections","network"]],["Detection",["Security Alerts","alert"],["Behavioral Analysis","activity"],["Malware Detection","shield"],["Ransomware Detection","lock"],["File Integrity","file"]],["Investigation",["Threat Hunting","target"],["Attack Timeline","clock"],["MITRE ATT&CK","network"],["Threat Intelligence","globe"]],["Response",["Incident Management","box"],["Quarantine","shield"],["Process Termination","terminal"],["Isolation","monitor"]],["Administration",["Rules","file"],["Reports","file"],["Audit Logs","list"],["Settings","gear"]]];
const active="Attack Timeline";
$("nav").innerHTML=groups.map(g=>'<h3>'+esc(g[0])+'</h3>'+g.slice(1).map(([n,i])=>'<button type="button" class="'+(n===active?"active":"")+'" data-nav="'+esc(n)+'" '+(n===active?'aria-current="page"':'')+'>'+icon(i)+esc(n)+'</button>').join("")).join("");
const launchParams=new URLSearchParams(location.hash.slice(1));
let token=launchParams.get("token")||"";
// Tab-scoped and origin-scoped only; never use localStorage or log the token.
try{if(token)sessionStorage.setItem("endpointshield.timeline.token",token);else token=sessionStorage.getItem("endpointshield.timeline.token")||"";}catch(_){}
if(location.hash)history.replaceState(null,"",location.pathname+location.search);
const sources=["Process","Network","Detection","Integrity"];
const colors={Process:"#45d9e5",Network:"#8c91ff",Detection:"#f3be70",Integrity:"#4bd4a3"};
const types={newly_observed:"Newly observed",initial_observation:"Initial observation",no_longer_sampled:"No longer sampled",sample_count_changed:"Multiplicity changed",association_changed:"Association changed",baseline:"Baseline",coverage_gap:"Coverage gap"};
const stamp=x=>x?String(x).replace("T"," ").replace(/(?:Z|\+00:00)$/," UTC"):"—";
const short=x=>stamp(x).slice(11,19);
const demoCoverage=Object.fromEntries(sources.map(s=>[s,{usable:true,partial:false,sampled:0,reason:"Illustrative source coverage"}]));
const demoTime=i=>"2026-12-06T09:"+String(20+i).padStart(2,"0")+":00Z";
const de=(i,c,source,kind,title,subject,entity,evidence,confidence,level="context")=>({id:"DEMO-"+i,capture_id:c,time:demoTime(c),source,kind,title,subject,entity,evidence,confidence,level});
const demoEvents=[
 ...sources.map((s,i)=>de(i+1,1,s,"baseline","Comparison reference established",s,null,{sampled:20},"Synthetic coverage","coverage")),
 de(5,2,"Process","newly_observed","Process identity","powershell.exe","demo-process", {pid:4120,ppid:2000,created:"2026-12-06T09:21:50Z",parent_state:"Sampled association"},"Illustrative PID + creation time"),
 de(6,2,"Detection","newly_observed","Office-associated shell","powershell.exe","demo-process",{rule_id:"ES-B01",parent:"excel.exe",parent_pid:2000},"Illustrative sampled identity","review"),
 de(7,3,"Network","newly_observed","Socket tuple","powershell.exe","demo-process",{pid:4120,protocol:"TCP",state:"ESTABLISHED",local:{ip:"192.0.2.10",port:45120},remote:{ip:"198.51.100.20",port:443}},"Illustrative candidate PID/name association"),
 de(8,4,"Integrity","newly_observed","Baseline drift: modified","lab/config.txt","demo-file",{kind:"modified",path:"lab/config.txt",before:{sha256:"a".repeat(64)},after:{sha256:"b".repeat(64)}},"Illustrative scoped file comparison","review"),
 de(9,5,"Network","no_longer_sampled","Socket tuple","powershell.exe","demo-process",{pid:4120,remote:{ip:"198.51.100.20",port:443}},"Illustrative candidate PID/name association"),
 de(10,5,"Process","no_longer_sampled","Process identity","powershell.exe","demo-process",{pid:4120,created:"2026-12-06T09:21:50Z"},"Illustrative PID + creation time")
];
const demo={source:"synthetic_timeline",mode:"demo",host:"DEMO-ENDPOINT",captured_at:demoTime(5),capture_id:5,limit:600,evicted:0,omitted:0,coverage:demoCoverage,events:demoEvents,captures:[1,2,3,4,5].map(id=>({id,time:demoTime(id),coverage:demoCoverage,total:demoEvents.filter(e=>e.capture_id===id).length,counts:Object.fromEntries(sources.map(s=>[s,demoEvents.filter(e=>e.capture_id===id&&e.source===s).length]))}))};
let live=false,payload=demo,selected="DEMO-6",captureFilter=null,entityFilter=null,busy=false,error="",generation=0,timer=null,pins=[];
const notebooks={demo:{pins:[],note:""},live:{pins:[],note:""}};
const val=(id,fallback)=>$(id).value||fallback;
const events=()=>payload?.events||[];
const sel=()=>events().find(e=>e.id===selected);
const badge=e=>'<span class="tl-badge '+(e.level==="review"?"review":e.level==="coverage"?"coverage":"context")+'"><i></i>'+esc(e.level)+'</span>';
const src=e=>'<span class="tl-source" style="--source:'+colors[e.source]+'"><i></i>'+esc(e.source)+'</span>';
function filtered(){
 const q=val("search","").trim().toLowerCase();
 return events().filter(e=>(captureFilter==null||e.capture_id===captureFilter)&&(entityFilter==null||e.entity===entityFilter)&&(val("source","all")==="all"||e.source===val("source","all"))&&(val("kind","all")==="all"||e.kind===val("kind","all"))&&(val("level","all")==="all"||e.level===val("level","all"))&&(!q||[e.id,e.title,e.subject,e.source,e.kind,JSON.stringify(e.evidence)].join(" ").toLowerCase().includes(q))).sort((a,b)=>val("sort","desc")==="asc"?a.capture_id-b.capture_id||events().indexOf(a)-events().indexOf(b):b.capture_id-a.capture_id||events().indexOf(b)-events().indexOf(a));
}
function captureWindow(){
 const caps=(payload?.captures||[]).slice(-12),max=Math.max(1,...caps.flatMap(c=>sources.map(s=>c.counts[s]||0)));
 if(!caps.length){$("timeline").innerHTML='<div class="tl-empty">No capture history. Start live collection.</div>';$("windowSummary").textContent="0 displayed captures · 0 retained records · All capture scope";return;}
 $("timeline").innerHTML='<div class="swim-scroll"><div class="swim" style="--cols:'+caps.length+'"><div class="lane-label">CAPTURE / UTC</div>'+caps.map(c=>'<button class="capture-head '+(captureFilter===c.id?"active":"")+'" data-cap="'+c.id+'"><b>#'+c.id+'</b><small>'+esc(short(c.time))+'</small></button>').join("")+sources.map(s=>'<div class="lane-label" style="--source:'+colors[s]+'"><i></i>'+s+'</div>'+caps.map(c=>{const n=c.counts[s]||0;return '<button class="lane-cell '+(captureFilter===c.id?"active":"")+'" style="--source:'+colors[s]+';--fill:'+Math.round(n/max*100)+'%" data-cap="'+c.id+'" title="'+esc(s+" · "+n+" emitted observations")+'"><span></span><b>'+n+'</b></button>';}).join("")).join("")+'</div></div>';
 $("timeline").querySelectorAll("[data-cap]").forEach(b=>b.onclick=()=>{captureFilter=Number(b.dataset.cap);selected=null;render();});
 $("windowSummary").innerHTML='<span><b>'+caps.length+'</b> displayed captures</span><span><b>'+events().length+'</b> retained records</span><span><b>'+esc(captureFilter==null?"All":"#"+captureFilter)+'</b> capture scope</span>';
}
function chain(){
 const e=sel();
 if(!e){$("chain").innerHTML='<div class="tl-empty">Select an observation from the ledger.</div>';$("entityFlag").textContent="NO SELECTION";return;}
 const related=e.entity?events().filter(x=>x.entity===e.entity):[e];
 // Retained order, not an assertion of causality. Keep selected record within view.
 const index=related.findIndex(x=>x.id===e.id),from=Math.max(0,Math.min(index-2,related.length-5)),segment=related.slice(from,from+5);
 $("entityFlag").textContent=e.entity?related.length+" RELATED RECORDS":"SINGLE RECORD";
 $("chain").innerHTML='<div class="sequence">'+segment.map(x=>'<button class="sequence-node '+(x.id===e.id?"selected":"")+'" data-event="'+esc(x.id)+'" style="--source:'+colors[x.source]+'"><small>#'+x.capture_id+' · '+esc(short(x.time))+'</small><span class="seq-icon">'+icon(x.source==="Process"?"terminal":x.source==="Network"?"network":x.source==="Detection"?"alert":"file",23)+'</span><b>'+esc(x.source)+'</b><strong>'+esc(types[x.kind])+'</strong><em>'+esc(x.subject)+'</em></button>').join("")+'</div>'+(related.length>5?'<small>Showing '+segment.length+' of '+related.length+' related retained records; use the entity pivot for the complete ledger.</small>':'')+'<button class="outline" id="pivotSelected" '+(e.entity?"":"disabled")+'>Focus this entity</button>';
 $("chain").querySelectorAll("[data-event]").forEach(b=>b.onclick=()=>{const id=b.dataset.event;if(!filtered().some(x=>x.id===id))resetFilters();selected=id;render();});
 if(e.entity)$("pivotSelected").onclick=()=>{entityFilter=e.entity;captureFilter=null;resetFields();selected=e.id;render();};
}
function entities(){
 const groups=new Map();
 for(const e of events())if(e.entity){if(!groups.has(e.entity))groups.set(e.entity,[]);groups.get(e.entity).push(e);}
 const ranked=[...groups.entries()].sort((a,b)=>b[1].length-a[1].length).slice(0,8);
 $("entities").innerHTML=ranked.length?ranked.map(([key,list])=>'<button class="entity-row '+(entityFilter===key?"active":"")+'" data-entity="'+esc(key)+'"><div><strong>'+esc(list[0].subject)+'</strong><small>'+esc([...new Set(list.map(e=>e.source))].join(" · "))+'</small></div><b>'+list.length+'</b></button>').join(""):'<div class="tl-empty">No correlated entities yet. Capture changes to populate investigation pivots.</div>';
 $("entities").querySelectorAll("[data-entity]").forEach(b=>b.onclick=()=>{entityFilter=b.dataset.entity;captureFilter=null;resetFields();selected=null;render();});
 $("clearEntity").disabled=entityFilter===null;
}
function detail(){
 const e=sel();$("pin").disabled=!e;
 if(!e){$("detail").innerHTML='<p>No selected observation.</p>';chain();return;}
 $("detail").innerHTML='<div class="detail-title">'+src(e)+badge(e)+'<h3>'+esc(e.title)+'</h3><p>'+esc(e.subject)+'</p></div>'+[["Record ID",e.id],["Observed",stamp(e.time)],["Capture","#"+e.capture_id],["Interpretation",types[e.kind]],["Association / confidence",e.confidence]].map(([k,v])=>'<div class="tl-kv"><small>'+esc(k)+'</small><b>'+esc(v)+'</b></div>').join("")+'<h4>Raw evidence</h4><pre>'+esc(JSON.stringify(e.evidence,null,2))+'</pre><p class="tl-caption">Contextual observation, not a confirmed attack or exact event timestamp.</p>';chain();
}
function table(){
 const list=filtered();if(!list.some(e=>e.id===selected))selected=list[0]?.id??null;
 $("resultCount").textContent=list.length+" / "+events().length+" retained records";
 $("query").textContent="CAPTURE "+(captureFilter??"ALL")+" / ENTITY "+(entityFilter?"PIVOT":"ALL")+" / SOURCE "+val("source","all")+" / TYPE "+val("kind","all")+" / LEVEL "+val("level","all");
 $("rows").innerHTML=list.map(e=>'<tr class="'+(selected===e.id?"chosen":"")+'"><td><button class="rowpick" data-id="'+esc(e.id)+'">#'+e.capture_id+' · '+esc(short(e.time))+'</button><small>'+esc(e.id)+'</small></td><td>'+src(e)+'</td><td><b>'+esc(types[e.kind])+'</b><small>'+esc(e.title)+'</small></td><td>'+esc(e.subject)+'</td><td>'+badge(e)+'</td></tr>').join("")||'<tr><td colspan="5">No matching retained evidence.</td></tr>';
 $("rows").querySelectorAll("[data-id]").forEach(b=>b.onclick=()=>{selected=b.dataset.id;table();});detail();
}
function renderPins(){
 $("pins").innerHTML=pins.length?pins.map((e,i)=>'<div class="pin-row"><span>'+src(e)+' <b>'+esc(e.subject)+'</b><small>'+esc(e.id+" · "+stamp(e.time))+'</small></span><button class="outline" data-unpin="'+i+'">Remove</button></div>').join(""):'<div class="tl-empty">Pin selected evidence to build an analyst case.</div>';
 $("pins").querySelectorAll("[data-unpin]").forEach(b=>b.onclick=()=>{pins.splice(Number(b.dataset.unpin),1);renderPins();});
}
function render(){
 $("modeBadge").textContent=live?"LIVE · READ ONLY":"SYNTHETIC CASE";$("mode").textContent=live?"Demo mode":"Live mode";$("auto").textContent=timer?"Auto: 10s":"Auto: off";$("auto").disabled=!live||!token;$("capture").disabled=!live||!token||busy;$("capture").textContent=busy?"Capturing…":"Capture now";$("export").disabled=!payload;
 $("status").textContent=error?"Collection unavailable":busy?"Collecting endpoint evidence":payload?live?"Observed chronology ready":"Illustrative investigation case":"Awaiting first capture";
 $("statusDetail").textContent=error||(live?"Snapshots record observation time. No automatic attack verdict or response.":"Synthetic evidence only. Switch to Live mode to collect actual endpoint observations.");
 $("stamp").textContent=payload?payload.host+" · "+stamp(payload.captured_at):"—";
 const metrics=[["Retained observations",payload?events().length:null,"activity","cyan"],["Review leads",payload?events().filter(e=>e.level==="review").length:null,"alert","amber"],["Correlated entities",payload?new Set(events().map(e=>e.entity).filter(Boolean)).size:null,"network","violet"],["Source coverage",payload?sources.filter(s=>payload.coverage[s]?.usable&&!payload.coverage[s]?.partial).length+"/4":null,"shield","green"],["Capture sequence",payload?payload.capture_id:null,"clock","cyan"]];
 $("metrics").innerHTML=metrics.map(([k,v,i,c])=>'<div class="tl-metric '+c+'"><div>'+icon(i,22)+'<small>'+esc(k)+'</small></div><strong>'+esc(v)+'</strong></div>').join("");
 $("coverage").innerHTML=sources.map(s=>{const c=payload?.coverage[s];return '<div class="coverage-row"><div>'+src({source:s})+'<span class="coverage-state '+(c?.usable&&!c.partial?"ok":c?.usable?"partial":"gap")+'">'+esc(c?c.usable?c.partial?"PARTIAL":"SAMPLED":"GAP":"—")+'</span></div><small>'+esc(c?.reason||"Awaiting capture")+'</small><b>'+esc(c?.sampled!=null?c.sampled+" sampled":"")+'</b></div>';}).join("");
 $("retention").textContent=payload?"Retention: "+payload.limit+" records · "+payload.evicted+" evicted · "+payload.omitted+" omitted by capture cap. Source visibility is not guaranteed.":"Retention is bounded and session-local.";
 captureWindow();entities();table();renderPins();
}
function resetFields(){for(const id of ["source","kind","level"])$(id).value="all";$("search").value="";$("sort").value="desc";}
function resetFilters(){resetFields();captureFilter=null;entityFilter=null;}
async function collect(){
 if(!live||busy)return;
 if(!token){error="Private session missing. Relaunch using launch_timeline.py; no token entry is needed.";render();return;}
 const g=generation;busy=true;error="";render();
 try{const r=await fetch("/api/timeline",{headers:{Authorization:"Bearer "+token},cache:"no-store"});if(g!==generation)return;if(r.status===401){token="";stop();try{sessionStorage.removeItem("endpointshield.timeline.token");}catch(_){}throw Error("Private session expired or invalid. Relaunch using launch_timeline.py; do not retry this old tab.");}if(!r.ok)throw Error(r.status===503?"Collector temporarily unavailable or busy. Retry capture.":"Local API status "+r.status+". Retry capture.");const data=await r.json();if(g!==generation)return;if(data.source!=="endpoint_observation_timeline"||!Array.isArray(data.events)||!Array.isArray(data.captures))throw Error("Unexpected response");payload=data;if(captureFilter!=null&&!data.captures.some(c=>c.id===captureFilter))captureFilter=null;}
 catch(e){if(g===generation)error=String(e.message||e);}
 finally{if(g===generation){busy=false;render();}}
}
function stop(){if(timer){clearInterval(timer);timer=null;}}
$("mode").onclick=()=>{generation++;stop();notebooks[live?"live":"demo"]={pins,note:val("note","")};live=!live;busy=false;error="";payload=live?null:demo;selected=live?null:"DEMO-6";const saved=notebooks[live?"live":"demo"];pins=saved.pins;$("note").value=saved.note;resetFilters();render();if(live)collect();};
$("capture").onclick=collect;$("auto").onclick=()=>{if(!live||!token)return;if(timer)stop();else timer=setInterval(collect,10000);render();};
$("allCaptures").onclick=()=>{captureFilter=null;selected=null;render();};$("clearEntity").onclick=()=>{entityFilter=null;selected=null;render();};
$("reset").onclick=()=>{resetFilters();selected=null;render();};$("search").oninput=table;for(const id of ["source","kind","level","sort"])$(id).onchange=table;
$("pin").onclick=()=>{const e=sel();if(e&&pins.length<50&&!pins.some(x=>x.id===e.id)){pins.push(e);renderPins();}};
$("export").onclick=()=>{if(!payload)return;const data={timeline:payload,filters:{capture:captureFilter,entity:entityFilter,source:val("source","all"),kind:val("kind","all"),level:val("level","all"),search:val("search","")},matches:filtered(),pinned:pins,analyst_note:val("note","").slice(0,3000),interpretation:"Observed snapshots, not confirmed attacks. Contains private endpoint evidence."};const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="endpointshield-timeline-"+(live?"live":"demo")+".json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
$("nav").querySelectorAll("[data-nav]").forEach(b=>b.onclick=()=>{if(b.dataset.nav==="Settings"){location.assign("/settings"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Audit Logs"){location.assign("/audit"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Reports"){location.assign("/reports"+(token?"#token="+encodeURIComponent(token):""));return;}if(b.dataset.nav==="Rules"){location.assign("/rules"+(token?"#token="+encodeURIComponent(token):""));return;}const n=b.dataset.nav;if(n===active)return;const path={"Security Dashboard":"/","Live Activity":"/activity","Device Inventory":"/inventory","Agent Management":"/agents","Process Explorer":"/processes","Network Connections":"/network","Security Alerts":"/alerts","Behavioral Analysis":"/behavior","Malware Detection":"/malware","Ransomware Detection":"/ransomware","File Integrity":"/fim","Threat Hunting":"/hunting","Attack Timeline":"/timeline","MITRE ATT&CK":"/attack","Threat Intelligence":"/intel","Incident Management":"/incidents","Quarantine":"/quarantine","Process Termination":"/response-process","Isolation":"/isolation"}[n];if(path){location.assign(path+(token?"#token="+encodeURIComponent(token):""));return;}$("drawerTitle").textContent=n;$("drawerContent").textContent="Planned module. No action executed.";$("drawer").showModal();});$("close").onclick=()=>$("drawer").close();render();
if(launchParams.get("live")==="1"){
 $("mode").onclick();
 const q=launchParams.get("search");
 if(q){$("search").value=q.slice(0,200);table();}
}
