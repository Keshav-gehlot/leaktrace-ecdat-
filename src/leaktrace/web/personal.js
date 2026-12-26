/* Personal copies (personal.py): EXPERIMENTAL. Which wordings are swapped, who holds a copy, and whether a found copy fits one.
   A fit names a copy, not a person who leaked it, and every place on this page says so. */
"use strict";
const FITS = {fits: ["Fits, to be checked", "wait", "finding"], "does not fit": ["Does not fit", "", "alone"], waiting: ["Waiting for the witnesses", "wait", "pending"], "not compared": ["Not compared", "", "alone"]};
let personalAgain = 0, offered = null;
const ownPairs = text => text.split("\n").map(x => x.trim()).filter(Boolean).map(x => { const [a, b, ...more] = x.split("="); if (!a?.trim() || !b?.trim() || more.length) throw new Error("Write each pair as: one wording = the other wording"); return [a.trim(), b.trim()]; });

function foundCopy(d, x) {
  const box = el("article", null, "ask"), t = el("div", null, "scroll stack"), h = el("div", null, "head"), n = el("div"), fits = x.people.some(p => p.result === "fits"), g = x.together, open_ = g.waiting || x.people.some(p => p.result === "waiting"), known = x.people.some(p => p.result === "not compared");
  n.append(el("h3", x.source || "Copy " + x.copy), el("p", brief(x.at) + ". " + x.read + " of " + x.of + " places could be read." + (x.number ? " File " + x.number + " compared for this document: the number is signed and in the log, and the later the file, the more of it has to fit." : ""), "soft"));
  h.append(n, open_ ? pill("Waiting for the witnesses", "wait") : fits ? pill("Fits a copy, to be checked", "wait", "finding") : g.people.length ? pill("Fits " + (g.people.length === 3 ? "three" : "two") + " copies together, to be checked", "wait", "finding") : known && x.people.every(p => p.result === "not compared") ? pill("Not compared", "", "alone") : pill("Fits no copy", "", "alone")); box.append(h);
  if (g.people.length) { const names = el("p"); g.people.forEach((p, i) => names.append(i ? i === g.people.length - 1 ? " and " : ", " : "", p.name ? about("person:" + p.account_id, p.name) : "somebody whose data were erased"));
    box.append(names, el("p", "No single copy fits, but the copies given to these people do when they are mixed. " + (g.each ? "Each of them explains places in the file that the others cannot. By chance, somebody whose copy was not used is named in at most 1 of 1,000 documents. The witness's word is behind this: it keeps the wordings closed." :
      "Of " + g.alike + " places where all of them received the same wording, " + (g.slips ? g.alike - g.slips + " agree" : "every one agrees") + ". At least one of these copies was used. This document has an older rule, so the others may have nothing to do with it."), "soft")); }
  table(t, ["Copy given to", "Wording"], x.people.map(p => [about("person:" + p.account_id, p.name), g.people.some(q => q.account_id === p.account_id) ? pill("Fits only together", "wait", "finding") : pill(...FITS[p.result])]), "Nobody has received a copy yet.", "copyof"); box.append(t);
  if (!open_ && !fits && x.read < d.needed) box.append(el("p", "Too little of the text could be read to name a copy. At least " + Math.ceil(d.needed) + " places are needed.", "soft"));
  if (known) box.append(el("p", "\u201cNot compared\u201d means that an earlier file already told the server something about that copy, so a fit now would prove nothing.", "soft"));
  return box;
}
async function openPersonal() {
  clearTimeout(personalAgain); const admin = kind === "admin", [r, docs] = await Promise.all([api("/personal"), api("/forensics/documents")]);
  $("personalrule").replaceChildren(...(r.allowed ? [] : [el("p", "Switched off. Nobody gets a personal copy until the privacy notice tells people about it.", "bad"), ...(admin ? [row(button("Open the privacy notice", () => go("settings", "", {tab: "privacy"}), "privacy"))] : [])]),
    ...(r.allowed && !r.witnesses ? [el("p", "No witness is known to this server yet. Personal copies need one that keeps running, because the witness decides who gets which wording: leaktrace cosign --register --every 60", "bad")] : []));
  $("personallist").replaceChildren(...(r.documents.length ? r.documents.map(d => {
    const c = el("article", null, "ask"), dl = el("dl"); c.append(el("h3", d.title));
    list(dl, [["Document", about("doc:" + d.doc_id, d.doc_id, "plain mono")], ["Places that differ", d.places], ["Finds", d.leakers === 1 ? "one person" : (d.leakers === 3 ? "up to three" : "up to two") + " people who mix their copies, named together if none fits alone"], ...(d.changes ? [["One person", "is still found with up to " + d.changes + " places changed"]] : []), ["Drawn by", many(d.dealers, "witness", "witnesses")], ["Copies given out", d.given_out + (d.waiting ? ", and " + d.waiting + " asked for" : "")], ["Drawn so far", d.drawn + " of " + d.most + " at most"], ["Files compared", d.most_copies ? d.copies.length + " of " + d.most_copies + " at most" : d.compared + ", no limit: every file is counted, and the rule gets stricter"]]);
    c.append(dl, ...d.copies.map(x => foundCopy(d, x))); return c;
  }) : [nothing("No document is given out as personal copies.", "copyof")]));
  const mine = new Set(r.documents.map(d => d.doc_id)), pick = (s, ds) => { const was = s.value; s.replaceChildren(...ds.map(d => new Option(d.doc_id + ": " + d.title, d.doc_id))); if (ds.some(d => d.doc_id === was)) s.value = was; };
  pick($("personalcompare").elements.doc, r.documents); $("personalfound").hidden = !r.documents.length;
  if (admin) { const free = docs.filter(d => d.stored && !mine.has(d.doc_id)); pick($("personalplaces").elements.doc, free); $("personalnew").hidden = !r.allowed || !r.witnesses || !free.length; }
  if (r.documents.some(d => d.waiting || d.copies.some(x => x.people.some(p => p.result === "waiting")))) personalAgain = setTimeout(personalLook, 5000);
}
function personalLook() {
  if (!kind || route.view !== "evidence" || route.q.tab !== "personal") return; const later = () => { clearTimeout(personalAgain); personalAgain = setTimeout(personalLook, 5000); };
  if (document.querySelector("dialog[open]")) later(); else openPersonal().catch(later);
}
/* the owner looks at every place before anything is swapped: only they know whether both wordings mean the same there */
function showPlaces(doc, own, r) {
  offered = {doc, own}; const box = $("placelist"), count = el("p", null, "soft"), sel = el("select"), wrap = el("label", "Witnesses that draw");
  const ticks = r.places.map(p => { const l = el("label", null, "check full place"), i = el("input"), t = el("span"); i.type = "checkbox"; i.checked = true; i.value = p.n; t.append(el("span", "… " + p.before + " ", "mute"), el("strong", p.here), " or ", el("strong", p.other, "copper"), el("span", " " + p.after + " …", "mute")); l.append(i, t); return l; });
  [1, 3, 5].filter(n => n <= Math.max(1, r.witnesses)).forEach(n => sel.append(new Option(n === 1 ? "1: the server and this witness must not work together" : n + ": up to " + (n - 1) / 2 + " may be dishonest", n))); wrap.append(sel);
  const go_ = button("Give out personal copies", async () => {
    const keep_ = ticks.map(l => l.firstChild).filter(i => i.checked).map(i => +i.value);
    if (!await ask({title: "Give " + doc + " out as personal copies?", text: "From now on it can only be opened with: leaktrace open --keys. This cannot be undone for this document. Copies people already have stay as they are.", yes: "Give out personal copies"})) return;
    await api("/personal/" + encodeURIComponent(doc), {keep: keep_, own, dealers: +sel.value}); box.replaceChildren(); offered = null; await openPersonal(); await showLog(); say("Done. Each person now gets the document in a wording of their own.");
  }, "copyof", ""), tell = () => { const n = ticks.filter(l => l.firstChild.checked).length, need = r.needed * +sel.value;
    count.textContent = n + " places chosen, at least " + need + " needed. " + (n < need ? "" : +sel.value > 1 ? "With several witnesses, a copy leads to one person only. People who mix their copies may stay unnoticed." :
      n >= r.for_three ? "Enough to find one, two or three people who mix their copies." : n >= r.for_two ? "Enough to find one or two people who mix their copies. For three, " + r.for_three + " places are needed." :
      n >= r.for_pair ? "Enough to find one person, or two who mix their copies: those two are then named together. For three, " + r.for_three + " places are needed." :
      "Enough to find one person. Two people who mix their copies need " + r.for_pair + " places, three need " + r.for_three + "."); go_.disabled = n < need; };
  box.replaceChildren(el("h3", "Read these places"), el("p", "Some people get the first wording, some the second. Take out every place where the two do not mean exactly the same.", "soft"), ...(ticks.length ? ticks : [nothing("No place in this document can be swapped. Add wordings of your own.", "document")]), row(wrap), count, row(go_));
  box.onchange = tell; tell();
}
