const assert=require("node:assert/strict"),vm=require("node:vm"),fs=require("node:fs");
for(const view of ["alerts","behavior"]){
 const elements=new Map();
 const make=id=>{if(!elements.has(id))elements.set(id,{innerHTML:"",textContent:"",value:id==="search"?"":"all",querySelectorAll:()=>[],click(){this.onclick?.();}});return elements.get(id);};
 const ctx=vm.createContext({document:{querySelector:()=>({dataset:{view}}),getElementById:id=>id==="chain"&&view==="alerts"?null:make(id)},location:{hash:"",pathname:"/"+view,search:""},history:{},URLSearchParams,Date,Map,Set,console});
 const run=x=>vm.runInContext(x,ctx);
 vm.runInContext(fs.readFileSync("detection.js","utf8"),ctx);
 assert.equal(run("rowsData().length"),5);
 assert.match(make("rows").innerHTML,/Office-associated shell/);
 assert.match(make("inspector").innerHTML,/Requires analyst context/);
 if(view==="behavior")assert.match(make("chain").innerHTML,/Rule evaluation/);
 make("severity").value="medium";run("table()");
 assert.equal(run("filtered().length"),1);
 make("reviewDone").click();assert.equal(run("review(current())"),"Reviewed");
 run("live=true;payload=null;render()");
 assert.match(make("coverage").innerHTML,/UNAVAILABLE/);
 assert.match(make("priority").innerHTML,/No readable source sample/);
 assert.match(make("inspector").innerHTML,/No selected finding/);
 console.log("PASS:",view,"demo, filtering, review, and unavailable UI");
}
