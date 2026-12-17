// A deliberate snapshot keeps live polling from replacing analyst drafts.
const dossier = $("#dossier");
let subject, snapshot, section, selectedCase, offset, busy=false;
const panel = $("#casePanel");
const notice = $("#caseNotice");

function investigate(address, caseId=null) {
  subject=address;
  selectedCase=caseId;
  section=caseId ? "Cases" : "Overview";
  offset=0;
  snapshot=null;
  panel.replaceChildren();
  $("#deviceTitle").textContent=address;
  $("#deviceMeta").textContent="";
  dossier.showModal();
  loadCase();
}

async function loadCase(action="", fields={}) {
  if (busy) return;
  busy=true;
  notice.textContent=action==="export"?"Preparing evidence archive…":"Loading…";
  dossier.setAttribute("aria-busy","true");
  try {
    const endpoint="/api/device/"+encodeURIComponent(subject)+"?page="+offset;
    const res=await fetch(endpoint,action?{method:"POST",headers:{"Content-Type":"application/json","X-RDD":"console"},
      body:JSON.stringify({...fields,action})}:{});
    if (!res.ok) {
      const error=await res.json().catch(()=>({}));
      throw Error(error.error || "Check access and inputs. Refresh before retrying.");
    }
    let message="";
    if (action==="export") {
      const digest=res.headers.get("X-Archive-SHA256");
      const file=await res.blob();
      const hash=await crypto.subtle.digest("SHA-256",await file.arrayBuffer());
      const actual=Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,"0")).join("");
      if (!digest || digest!==actual) throw Error("Archive checksum mismatch. Download cancelled.");
      const link=node("a");
      link.href=URL.createObjectURL(file);
      link.download="RDD-"+subject.replaceAll(":","")+"-"+digest.slice(0,12)+".zip";
      link.click();
      setTimeout(()=>URL.revokeObjectURL(link.href),60000);
      message="Download verified · SHA-256 "+digest;
      section="Custody";
    }
    const result=action ? await fetch(endpoint) : res;
    if (!result.ok) throw Error("Could not refresh. Reopen before retrying.");
    snapshot=await result.json();
    if (action==="create") selectedCase=snapshot.cases[0].id;
    if (action) refresh();
    notice.textContent=message;
    showSection(section);
  } catch (err) {
    notice.textContent=err.message;
  } finally {
    busy=false;
    dossier.removeAttribute("aria-busy");
  }
}

function editor(action, fields, caption, extra={}) {
  const editor=node("form");
  for (const [key,label,limit,value="",optional=false] of fields) {
    const control=node(limit>140?"textarea":"input");
    control.name=key;
    control.maxLength=limit;
    control.required=!optional;
    control.value=value;
    const holder=node("label",label);
    holder.append(control);
    editor.append(holder);
  }
  editor.append(node("button",caption));
  editor.onsubmit=e=>{
    e.preventDefault();
    loadCase(action,{...Object.fromEntries(new FormData(editor)),...extra});
  };
  return editor;
}

function showSection(name) {
  if (!snapshot) return;
  section=name;
  const {device:d,priority:r,trusted:t,valid}=snapshot;
  $("#deviceTitle").textContent=d.label || t?.name || d.hostname || d.mac;
  $("#deviceMeta").textContent=d.mac+"  /  "+d.ip+"  ·  Snapshot "+stamp(snapshot.as_of)+" "+zone;
  $("#bundle").disabled=!valid;
  $("#caseTabs").replaceChildren(...["Overview","Timeline","Cases","Custody"].map(tab=>{
    const item=button(tab,()=>showSection(tab));
    item.setAttribute("aria-pressed",tab===name);
    return item;
  }));
  panel.replaceChildren();
  if (!valid) panel.append(node("strong","Custody verification failed. Preserve the database before further review.","high"));
  if (name==="Overview") {
    const facts=node("dl");
    const fields={"Event sources":snapshot.sources.map(s=>s.source+" ("+s.n+")").join(", "),"Category":d.category,"Vendor hint":d.vendor,"Hostname":d.hostname,
      "Trust":t?"Trusted · "+t.name:"Unknown","Expected IP":t?.ip,
      "First observed":stamp(d.first_seen),"Last observed":stamp(d.last_seen),
      "Address type":(parseInt(d.mac.slice(0,2),16)&2)?"Locally assigned":"Universal prefix"};
    for (const [key,value] of Object.entries(fields)) {
      const cell=node("div");
      cell.append(node("dt",key),node("dd",value || "Unavailable"));
      facts.append(cell);
    }
    const risk=node("div","","line");
    risk.append(node("h2","Review priority"),badge(r.level));
    panel.append(risk,node("p",r.reasons.join(" · ")),facts,
      node("h2","Device activity · last 24 hours"),
      node("div","","plot"),node("div","","ticks"),node("small","","totals"));
    chart(snapshot.activity,panel);
    panel.append(node("h2","Identity label"),node("p","Use a verified name or category. Saving a label leaves device trust unchanged."),
      editor("label",[["label","Device label",100,d.label || ""],["category","Category (optional)",60,d.category || "",true]],"Save label"));
  }
  if (name==="Timeline") {
    const controls=node("div","","line");
    const newer=button("Newer",()=>{offset--;loadCase();});
    const older=button("Older",()=>{offset++;loadCase();});
    newer.disabled=!offset;
    older.disabled=!snapshot.more;
    controls.append(newer,node("small","Newest first · page "+(offset+1)),older);
    panel.append(controls);
    for (const row of snapshot.timeline) {
      const item=node("div","","entry");
      item.append(logTime(row.at),node("strong",row.kind+" #"+row.ref+" · "+row.description));
      if (row.kind==="alert") {
        const [severity,status,...parts]=row.detail.split(" / ");
        let message=parts.join(" / ");
        try { message=JSON.parse(message).message || message; } catch { /* legacy text */ }
        item.append(badge(severity),node("small"," "+status),node("p",[row.ip,message].filter(Boolean).join(" · ")));
      } else {
        item.append(node("p",[row.ip,row.detail].filter(Boolean).join(" · ")));
      }
      panel.append(item);
    }
    if (!snapshot.timeline.length) panel.append(node("p","No retained records on this page."));
  }
  if (name==="Cases") {
    panel.append(node("p","Open cases protect this device’s event rows during retention."),
      editor("create",[["title","Case title",140]],"Open case"));
    for (const item of snapshot.cases) {
      const box=node("details");
      box.open=item.id===selectedCase;
      box.append(node("summary","#"+item.id+" · "+item.title+" / "+item.status));
      for (const e of snapshot.custody.filter(e=>e.case_id===item.id)) {
        box.append(node("p",stamp(e.at)+" · "+e.action+" · "+e.actor),node("div",e.detail,"note"));
      }
      const ref={case_id:String(item.id)};
      if (item.status==="open") box.append(editor("note",[["detail","Analyst note",1500]],"Save note",ref));
      const op=item.status==="open"?"close":"reopen";
      box.append(editor(op,[["detail","Reason",1500]],op==="close"?"Close case":"Reopen case",ref));
      box.addEventListener("submit",()=>{selectedCase=item.id;});
      panel.append(box);
    }
  }
  if (name==="Custody") {
    panel.append(node("h2",valid?"Hash links verified":"Broken hash link"),
      node("p","Shared operator account · transfers are manual declarations. Store the latest record hash separately."));
    for (const e of [...snapshot.custody].reverse()) {
      const item=node("div","","entry");
      item.append(logTime(e.at),node("strong",e.action+" · "+e.actor+(e.case_id?" · Case #"+e.case_id:"")),
        node("div",e.detail,"note"),node("code","Record SHA-256 "+e.digest));
      if (e.artifact) item.append(node("code","ZIP SHA-256 "+e.artifact));
      if (e.action==="export") {
        const transfer=node("details");
        transfer.append(node("summary","Record a handoff"),editor("transfer",
          [["recipient","Recipient",100],["reason","Purpose and transfer method",500]],"Record transfer",{artifact:e.artifact}));
        item.append(transfer);
      }
      panel.append(item);
    }
  }
  dossier.scrollTop=0;
}
$("#dismiss").onclick=()=>dossier.close();
$("#reloadCase").onclick=()=>loadCase();
$("#bundle").onclick=()=>loadCase("export");
dossier.addEventListener("cancel",e=>{ if (busy) e.preventDefault(); });
