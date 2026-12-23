/* Personal copies (personal.py): EXPERIMENTAL. Which wordings are swapped, who holds a copy, and whether a found copy fits one.
   A fit names a copy, not a person who leaked it, and every place on this page says so. */
"use strict";
const FITS = {fits: ["Fits, to be checked", "wait", "finding"], "does not fit": ["Does not fit", "", "alone"], waiting: ["Waiting for the witnesses", "wait", "pending"]};
let personalAgain = 0, offered = null;
const ownPairs = text => text.split("\n").map(x => x.trim()).filter(Boolean).map(x => { const [a, b, ...more] = x.split("="); if (!a?.trim() || !b?.trim() || more.length) throw new Error("Write each pair as: one wording = the other wording"); return [a.trim(), b.trim()]; });

function foundCopy(d, x) {
  const box = el("article", null, "ask"), t = el("div", null, "scroll stack"), h = el("div", null, "head"), n = el("div"), fits = x.people.some(p => p.result === "fits"), open_ = x.people.some(p => p.result === "waiting");
  n.append(el("h3", x.source || "Copy " + x.copy), el("p", brief(x.at) + ". " + x.read + " of " + x.of + " places could be read.", "soft"));
  h.append(n, open_ ? pill("Waiting for the witnesses", "wait") : fits ? pill("Fits a copy, to be checked", "wait", "finding") : pill("Fits no copy", "", "alone")); box.append(h);
  table(t, ["Copy given to", "Wording"], x.people.map(p => [about("person:" + p.account_id, p.name), pill(...FITS[p.result])]), "Nobody has received a copy yet.", "copyof"); box.append(t);
  if (!open_ && !fits && x.read < d.needed) box.append(el("p", "Too little of the text could be read to name a copy. At least " + Math.ceil(d.needed) + " places are needed.", "soft"));
  return box;
}
async function openPersonal() {
  clearTimeout(personalAgain); const admin = kind === "admin", [r, docs] = await Promise.all([api("/personal"), api("/forensics/documents")]);
  $("personalrule").replaceChildren(...(r.allowed ? [] : [el("p", "Switched off. Nobody gets a personal copy until the privacy notice tells people about it.", "bad"), ...(admin ? [row(button("Open the privacy notice", () => go("settings", "", {tab: "privacy"}), "privacy"))] : [])]),
    ...(r.allowed && !r.witnesses ? [el("p", "No witness is known to this server yet. Personal copies need one that keeps running, because the witness decides who gets which wording: leaktrace cosign --register --every 60", "bad")] : []));
  $("personallist").replaceChildren(...(r.documents.length ? r.documents.map(d => {
    const c = el("article", null, "ask"), dl = el("dl"); c.append(el("h3", d.title));
    list(dl, [["Document", about("doc:" + d.doc_id, d.doc_id, "plain mono")], ["Places that differ", d.places], ["Drawn by", many(d.dealers, "witness", "witnesses")], ["Copies given out", d.given_out + (d.waiting ? ", and " + d.waiting + " asked for" : "")], ["Drawn so far", d.drawn + " of " + d.most + " at most"], ["Files compared", d.copies.length + " of " + d.most_copies + " at most"]]);
    c.append(dl, ...d.copies.map(x => foundCopy(d, x))); return c;
  }) : [nothing("No document is given out as personal copies.", "copyof")]));
  const mine = new Set(r.documents.map(d => d.doc_id)), pick = (s, ds) => { const was = s.value; s.replaceChildren(...ds.map(d => new Option(d.doc_id + ": " + d.title, d.doc_id))); if (ds.some(d => d.doc_id === was)) s.value = was; };
  pick($("personalcompare").elements.doc, r.documents); $("personalfound").hidden = !r.documents.length;
  if (admin) { const free = docs.filter(d => d.stored && !mine.has(d.doc_id)); pick($("personalplaces").elements.doc, free); $("personalnew").hidden = !r.allowed || !r.witnesses || !free.length; }
  if (r.documents.some(d => d.waiting || d.copies.some(x => x.people.some(p => p.result === "waiting")))) personalAgain = setTimeout(() => route.view === "evidence" && route.q.tab === "personal" && kind && !document.querySelector("dialog[open]") && openPersonal().catch(() => {}), 5000);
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
  }, "copyof", ""), tell = () => { const n = ticks.filter(l => l.firstChild.checked).length, need = r.needed * +sel.value, two = +sel.value === 1; count.textContent = n + " places chosen, at least " + need + " needed." + (n < need || !two ? "" : n >= r.for_two ? " Enough to find one of two people even if they compare their copies and mix them." : " From " + r.for_two + " places on, one of two people who compare their copies is found too."); go_.disabled = n < need; };
  box.replaceChildren(el("h3", "Read these places"), el("p", "Some people get the first wording, some the second. Take out every place where the two do not mean exactly the same.", "soft"), ...(ticks.length ? ticks : [nothing("No place in this document can be swapped. Add wordings of your own.", "document")]), row(wrap), count, row(go_));
  box.onchange = tell; tell();
}
