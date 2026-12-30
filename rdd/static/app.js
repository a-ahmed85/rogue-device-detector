"use strict";
const $ = s => document.querySelector(s);
const form = $("form"), search = $("#search"), toggle = $("#toggle");
let state, view = "Alerts", page = 0, mac = "", serial = 0, changing = false;
const expanded = new Set();
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
$("#zone").textContent = zone;
const clock = new Intl.DateTimeFormat("en-GB",{hour:"2-digit",minute:"2-digit",second:"2-digit",hourCycle:"h23"});
const day = new Intl.DateTimeFormat("en-GB",{day:"2-digit",month:"short",year:"numeric"});
function stamp(value) {
  if (!value) return "—";
  // SQLite CURRENT_TIMESTAMP is UTC but omits the offset.
  const iso = value.replace(" ","T");
  const date = new Date(/(Z|[+-]\d\d:\d\d)$/.test(iso) ? iso : iso+"Z");
  return isNaN(date) ? "—" : day.format(date)+" · "+clock.format(date);
}
function node(tag,text="",cls="") {
  const el=document.createElement(tag);
  el.textContent=text ?? "—";
  if (cls) el.className=cls;
  return el;
}
function svg(tag,attrs) {
  const el=document.createElementNS("http://www.w3.org/2000/svg",tag);
  for (const [key,value] of Object.entries(attrs)) el.setAttribute(key,value);
  return el;
}
function button(label,handler) {
  const el=node("button",label);
  el.onclick=handler;
  return el;
}
function badge(value) { return node("span",value,"badge "+value.toLowerCase()); }
function logTime(value) {
  const el=node("time",stamp(value));
  if (value) el.title=value+" (stored)";
  return el;
}
const queue=$("#queue");
let pendingRequest, timer, failures=0;
function scheduleRefresh() {
  clearTimeout(timer);
  if (!document.hidden && !changing) timer=setTimeout(refresh,2000 * 2**failures);
}
async function refresh() {
  clearTimeout(timer);
  pendingRequest?.abort();
  pendingRequest=new AbortController();
  const controller=pendingRequest;
  const timeout=setTimeout(()=>controller.abort(),8000);
  const ticket=++serial;
  try {
    const params=new URLSearchParams({page,mac,view,status:view==="Alerts"?queue.value:""});
    const response=await fetch("/api/state?"+params,{signal:controller.signal});
    if (!response.ok) throw Error();
    const data=await response.json();
    if (ticket!==serial) return;
    if (page && !(data.alerts || data.events)?.length) {
      page--;
      return refresh();
    }
    state={...data,view,page};
    render();
    failures=0;
    $("#sync").className="";
    $("#sync").textContent="Synced "+clock.format(new Date());
  } catch {
    if (ticket!==serial) return;
    failures=Math.min(4,failures+1);
    $("#collector").textContent="Collector status unknown";
    toggle.hidden=true;
    $("#sync").className="error";
    $("#sync").textContent="Disconnected · data may be stale";
  } finally {
    clearTimeout(timeout);
    if (ticket===serial) scheduleRefresh();
  }
}
async function change(action,data) {
  const control=["pause","resume"].includes(action);
  if (control) {
    changing=true;
    ++serial;
    toggle.disabled=true;
    toggle.textContent=action==="pause"?"Pausing…":"Resuming…";
  }
  try {
    const res=await fetch("/api/"+action,{method:"POST",body:JSON.stringify(data),
      headers:{"Content-Type":"application/json","X-RDD":"console"},signal:AbortSignal.timeout(9000)});
    if (action==="triage" && res.status===409) {
      alert("This alert changed since you opened it. Review its current status before trying again.");
      return;
    }
    if (!res.ok) throw Error();
    if (control) {
      state.collector.state=action==="pause"?"paused":"running";
      sensorStatus();
    }
    if (action==="approve") closeForm();
  } catch { alert("Could not confirm the change. Check the inputs and connection."); }
  finally {
    if (control) { toggle.disabled=false; changing=false; }
    await refresh();
  }
}
function sensorStatus() {
  const sensor=state.collector;
  const active=sensor.state==="running";
  $("#collector").textContent=sensor.mode+" / "+sensor.state+" · "+sensor.errors+" errors";
  $("#collector").className=active && !sensor.errors?"":"medium";
  toggle.hidden=!state.can_simulate || !(active || sensor.state==="paused");
  toggle.textContent=active?"Pause simulation":"Resume simulation";
  toggle.onclick=()=>change(active?"pause":"resume",{});
}
function closeForm() { form.reset(); form.hidden=true; }
function editDevice(d={},t={}) {
  form.hidden=false;
  form.elements.mac.value=d.mac || "";
  form.elements.name.value=t.name || d.hostname || "";
  form.elements.ip.value=t.ip || "";
  form.elements[d.mac?"name":"mac"].focus();
}
function select(tab,device="") {
  view=tab; mac=device; page=0;
  $(".scroll").inert=true;
  $("#scope").textContent="Loading…";
  $("#next").disabled=$("#back").disabled=true;
  search.value="";
  closeForm();
  $(".scroll").scrollTop=0;
  refresh();
}
function stream(id,data,format) {
  const items=data.map(d=>{
    const row=node("div");
    const [name,description,time]=format(d);
    row.append(node("strong",name,d.kind || ""),node("span",description),node("small",time));
    return row;
  });
  $(id).replaceChildren(...(items.length?items:[node("p","Waiting for observations")]));
}
const icons=[
  "M3 4h18v13H3zM12 17v4M8 21h8",
  "M12 2 21 6v6q0 6-9 10-9-4-9-10V6zM8 12l3 3 5-6",
  "M9 8a3 3 0 1 1 4 3q-1 1-1 3M12 17v.2M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0",
  "M12 3 1 21h22zM12 9v5M12 17v.3"
];
function chart(activity,root=null) {
  const peak=Math.max(1,...activity.map(a=>a.total));
  const graph=svg("svg",{viewBox:"0 0 960 76",preserveAspectRatio:"none",role:"img","aria-label":"Hourly observations"});
  const axis=root?root.querySelector(".ticks"):$("#axis");
  axis.replaceChildren();
  const now=Date.now();
  for (let i=0;i<24;i++) {
    const date=new Date(Math.floor(now/3600000-23+i)*3600000);
    const hour=date.toISOString().slice(0,13);
    const count=activity.find(a=>a.hour===hour)?.total || 0;
    const height=Math.max(1,75*count/peak);
    const rect=svg("rect",{x:i*40+2,y:76-height,width:36,height,rx:3});
    const title=svg("title",{});
    title.textContent=stamp(date.toISOString())+" · "+count+" observations";
    rect.append(title);
    graph.append(rect);
    if (i%4===0 || i===23) axis.append(node("span",clock.format(date).slice(0,5)));
  }
  (root?root.querySelector(".plot"):$("#chart")).replaceChildren(graph);
  (root?root.querySelector(".totals"):$("#range")).textContent=(root?["total"]:["total","fired","suppressed"]).map(key=>
    activity.reduce((n,a)=>n+a[key],0)+" "+key).join("  /  ");
}
function render() {
  const {devices,trusted,activity}=state;
  sensorStatus();
  $("#rate").textContent=state.minute+" events in last 60s";
  stream("#feed",state.feed,e=>[e.kind,(e.ip || "Unknown")+" · "+e.source+
    (e.fired?" · "+e.fired+" raised":e.suppressed?" · suppressed":""),stamp(e.at)]);
  stream("#arrivals",state.arrivals,d=>[d.ip,d.mac,stamp(d.first_seen)]);
  const known=new Set(trusted?.map(d=>d.mac));
  $("#latest").textContent="Latest event · "+(state.latest?stamp(state.latest):"Awaiting observations");
  const counts=state.counts ?? {observed:devices.length,trusted:trusted.length,
    unknown:devices.filter(d=>!known.has(d.mac)).length};
  const metrics={"Observed devices":counts.observed,"Trusted":counts.trusted,
    "Unknown":counts.unknown,"Open alerts":state.pending};
  $("#metrics").replaceChildren(...Object.entries(metrics).map(([label,value],i)=>{
    const card=node("article",label);
    const icon=svg("svg",{viewBox:"0 0 24 24","aria-hidden":"true"});
    icon.append(svg("path",{d:icons[i]}));
    card.append(node("b",value),icon);
    return card;
  }));
  chart(activity);
  renderTable();
}
function evidence(a) {
  const box=node("div",a.message);
  const details=node("details");
  details.open=expanded.has(a.id);
  const [why,how]=explain(a);
  details.append(node("summary","Why "+a.severity+"? · Mitigation"));
  for (const [label,text] of [["Reason",why],["Mitigation",how]]) {
    const line=node("p");
    line.append(node("b",label+"  "),document.createTextNode(" "+text));
    details.append(line);
  }
  details.ontoggle=()=>{
    if (details.isConnected) details.open?expanded.add(a.id):expanded.delete(a.id);
  };
  box.append(details,button("IP context & review",()=>reviewAlert(a)));
  return box;
}
function renderTable() {
  if (!state || state.view!==view || state.page!==page) return;
  $(".scroll").inert=false;
  document.querySelectorAll("nav button").forEach(b=>b.setAttribute("aria-pressed",b.textContent===view));
  $("#add").hidden=view!=="Inventory";
  search.placeholder=view==="Inventory"?"Search IP, MAC, label, category, vendor or trust":
    ["Alerts","History"].includes(view)?"Search this page":"Search "+view.toLowerCase();
  queue.hidden=view!=="Alerts";
  $("footer").hidden=view!=="History" && view!=="Alerts";
  $("#all").hidden=view!=="History";
  $("#back").disabled=page===0;
  $("#next").disabled=!state.more;
  const query=search.value.trim().toLowerCase();
  const table=$("table");
  function rows(scope,headings,data,cells,match) {
    const filtered=data.filter(d=>!query || (match?match(d):Object.values(d).some(v=>String(v??"").toLowerCase().includes(query)) ||
      stamp(d.at || d.created_at).toLowerCase().includes(query)));
    $("#scope").textContent=scope+" · "+filtered.length+" shown";
    const signature=JSON.stringify([view,headings,filtered,view==="Inventory"?state.trusted:null]);
    if (table.lastSignature===signature) return;
    const head=node("thead"), body=node("tbody");
    const titles=head.insertRow();
    headings.split("|").forEach(h=>titles.append(node("th",h)));
    for (const d of filtered) {
      const row=body.insertRow();
      cells(d).forEach(value=>{
        const cell=row.insertCell();
        if (Array.isArray(value)) cell.append(...value);
        else if (value instanceof Node) cell.append(value);
        else cell.textContent=value ?? "—";
      });
    }
    if (!filtered.length) {
      const cell=body.insertRow().insertCell();
      cell.colSpan=titles.cells.length;
      cell.textContent=query?"No matches. Try another value.":"No records yet.";
    }
    table.replaceChildren(head,body);
    table.lastSignature=signature;
  }
  if (view==="Alerts") rows((queue.value || "Unresolved first")+" · page "+(page+1),"Severity|Signal|Evidence & guidance|Time|Status|Change",state.alerts,
    a=>[[badge(a.severity),reviewRate(a)],a.type==="dns_spoof"?"DNS response conflict":a.type.replaceAll("_"," "),evidence(a),logTime(a.created_at),badge(a.status),
      ["acknowledged","resolved","open"].filter(s=>s!==a.status).map(status=>
        button({acknowledged:"Acknowledge",resolved:"Resolve",open:"Reopen"}[status],()=>change("triage",{id:String(a.id),status,expected:a.status})))]);
  if (view==="History") rows((mac || "All devices")+" · page "+(page+1),
    "Time|Source|Protocol|MAC|IP|Raised|Suppressed",state.events,
    e=>[logTime(e.at),e.source,e.kind,e.mac,e.ip,e.fired,e.suppressed]);
  if (view==="Cases") rows("All cases","ID|Case|Device|Status|Updated|Review",state.cases,
    c=>[c.id,c.title,c.mac,badge(c.status),logTime(c.updated),[button("Investigate",()=>investigate(c.mac,c.id))]]);
  if (view==="Audit") rows("Latest 25 changes","Time|Action|MAC or alert ID|Label|Expected IP",state.actions,
    a=>[logTime(a.created_at),a.action,a.subject,a.label,a.ip]);
  if (view==="Inventory") {
    const known=new Map(state.trusted.map(d=>[d.mac,d]));
    const inventory=new Map(state.trusted.map(d=>[d.mac,{mac:d.mac}]));
    state.devices.forEach(d=>inventory.set(d.mac,d));
    const normalized=query.replace(/[:.\s-]/g,"");
    rows("Device registry","Trust|MAC|Name|Observed IP|Expected IP|Last seen|Manage",
      [...inventory.values()],d=>{
        const t=known.get(d.mac);
        const controls=[button("History",()=>select("History",d.mac)),button(t?"Edit":"Enroll",()=>editDevice(d,t))];
        if (d.first_seen) controls.unshift(button("Investigate",()=>investigate(d.mac)));
        if (t) controls.push(button("Revoke",()=>{
          if (confirm("Revoke trust for "+d.mac+"?")) change("revoke",{mac:d.mac});
        }));
        return [badge(t?"Trusted":"Unknown"),node("code",d.mac),d.label || t?.name || d.hostname,d.ip,t?.ip,logTime(d.last_seen),controls];
      },d=>{
        const t=known.get(d.mac);
        return [d.mac,d.ip,t?.ip,t?.name,d.hostname,d.vendor,d.label,d.category,t?"trusted":"unknown"].some(v=>
          String(v??"").toLowerCase().includes(query)) ||
          (normalized && !query.includes(".") && d.mac.replaceAll(":","").includes(normalized));
      });
  }
}
form.onsubmit=e=>{ e.preventDefault(); change("approve",Object.fromEntries(new FormData(form))); };
$("#add").onclick=()=>editDevice();
$("#cancel").onclick=closeForm;
document.querySelectorAll("nav button").forEach(b=>b.onclick=()=>select(b.textContent));
search.oninput=()=>{ $(".scroll").scrollTop=0; renderTable(); };
$("#next").onclick=()=>{page++;refresh();};
$("#back").onclick=()=>{page--;refresh();};
$("#all").onclick=()=>select("History");
refresh();
queue.onchange=()=>select("Alerts");
document.addEventListener("visibilitychange",()=>{
  clearTimeout(timer);
  if (!document.hidden && !changing) refresh();
});
