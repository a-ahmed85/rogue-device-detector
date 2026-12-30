"use strict";
function reviewRate(a) {
  const h=a.history;
  const label=h.percent===null?h.decided+"/20 decided":h.percent+"% false positives";
  const el=node("small",label,"rate");
  el.title="Review history for this signal and severity. Open IP context for details.";
  return el;
}
const reviewDialog=$("#review"), reviewNotice=$("#reviewNotice");
let reviewTicket=0;
$("#endReview").onclick=()=>reviewDialog.close();
async function reviewAlert(a) {
  const ticket=++reviewTicket;
  const body=$("#reviewBody"), h=a.history;
  body.replaceChildren();
  reviewNotice.textContent="Loading observations…";
  reviewDialog.showModal();
  try {
    const res=await fetch("/api/context/"+a.id,{signal:AbortSignal.timeout(8000)});
    if (!res.ok) throw Error();
    const data=await res.json();
    if (ticket!==reviewTicket || !reviewDialog.open) return;
    reviewNotice.textContent="";
    const note=text=>body.append(node("p",text));
    const section=text=>body.append(node("h3",text));
    body.append(badge(a.severity),node("strong","  #"+a.id+" · "+stamp(a.created_at)));
    note(a.message);
    note("Severity sets review priority. It does not establish an attack.");
    const d=data.dns;
    if (d) {
      section("DNS replies · "+d.qname);
      const replies=d.first && d.second?[d.first,d.second]:[{...a,answers:d.answers}];
      for (const r of replies) {
        const policy=!data.approved.length?"No resolver list configured":
          data.approved.includes(r.src_ip)?"Listed resolver":"Outside configured list";
        note((r.src_ip || "Unknown responder")+" · "+policy+" · Frame MAC "+(r.src_mac || "unknown"));
        body.append(node("code",(r.answers || []).join(", ") || "No address recorded"));
      }
      if (d.gap_ms!=null) note(d.gap_ms+" ms apart · client port "+d.client_port+" · transaction "+d.txid);
      if (replies.length===2) note(d.first.src_ip===d.second.src_ip?
        "Same responder IP. Compare both replies against that resolver’s logs. A frame MAC may belong to a router.":
        "Different responder IPs. Check whether the client queried both, including through a VPN.");
      note("Response data cannot establish which reply the client accepted or whether a connection followed.");
    }
    section((d?"Client IP":"Source IP")+" · "+(data.ip || "Unavailable"));
    if (data.gateway) note("Matches the configured gateway IP. Verify its MAC against network records.");
    note("Source observations within five minutes either side of this alert, up to 25 groups. Leases can change. Check timestamps before associating a device.");
    for (const r of data.observations) {
      body.append(node("strong",r.kind+" · "+(r.mac || "Unknown MAC")+" · "+r.total+" via "+r.source));
      note(stamp(r.first)+" – "+stamp(r.last));
    }
    if (!data.observations.length) note("No retained source observations in this window.");
    section("Response guidance");
    explain(a).forEach(note);
    section("Review history · same signal and severity");
    note(h.false+" false positives among "+h.decided+" decided alerts in this database · "+h.uncertain+" uncertain");
    note(h.interval?h.percent+"% false positives · approximate 95% Wilson interval "+h.interval.join("–")+"%":
      "Percentage available after 20 confirmed or false-positive decisions.");
    note("Reviews may be selective or repeated. This share cannot predict whether this alert is genuine.");
    section("Record a finding");
    note("Confirm a verified issue, mark a verified benign explanation as a false positive, or choose uncertain. This leaves status and trust unchanged.");
    const choice=node("select"), reason=node("textarea"), old=data.review;
    choice.setAttribute("aria-label","Finding");
    for (const [key,label] of Object.entries({uncertain:"Uncertain",confirmed:"Confirmed issue",false_positive:"False positive"}))
      choice.add(new Option(label,key));
    choice.value=old?.outcome || "uncertain";
    reason.value=old?.reason || "";
    reason.maxLength=300;
    reason.placeholder="Evidence or reason (3–300 characters). Saved in Audit.";
    reason.setAttribute("aria-label","Review reason");
    const save=button("Save finding",async()=>{
      if (reason.value.trim().length<3) { reviewNotice.textContent="Add a reason before saving."; return; }
      save.disabled=true;
      try {
        const result=await fetch("/api/review",{method:"POST",headers:{"Content-Type":"application/json","X-RDD":"console"},
          body:JSON.stringify({id:String(a.id),revision:String(old?.revision || 0),outcome:choice.value,reason:reason.value}),
          signal:AbortSignal.timeout(8000)});
        if (result.ok) {
          if (ticket===reviewTicket) reviewDialog.close();
          refresh();
        } else if (ticket===reviewTicket) reviewNotice.textContent=result.status===409?
          "Another review was saved. Reopen to compare before editing.":"Could not save. Check your input.";
      } catch {
        if (ticket===reviewTicket) reviewNotice.textContent="Save unconfirmed. Reopen to verify.";
      } finally { save.disabled=false; }
    });
    body.append(choice,reason,save);
    reviewDialog.scrollTop=0;
  } catch {
    if (ticket===reviewTicket) reviewNotice.textContent="Could not load context. Close and retry.";
  }
}
