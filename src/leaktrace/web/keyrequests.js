/* Key requests (keyrequests.py): a person signs for a document in this browser, the witnesses sign the log, the gate checks
   everything and only then the key comes, wrapped to the person's own delivery key. Each step shown is a check of the gate. */
"use strict";
const GATE = {"receipt signature does not verify": "The server signed a receipt for you", "unknown document": "The document is known",
  "tree head is not witnessed by a quorum": "Enough witnesses signed the log", "receipt index is outside the witnessed tree": "They signed it after your request",
  "receipt is not included in the witnessed tree": "Your receipt is in the log they signed", "recipient did not acknowledge this release": "Your own signature is in the receipt",
  "no witness has given its half of the key yet": "A witness gave its half of the key (sealed document)"};
const ENDED = {used: "Collected as often as allowed", expired: "Too old, ask again", ended: "Access has ended", "not shared": "No longer shared"};
const KEPT = "lt-keys", kept = () => { try { return JSON.parse(localStorage.getItem(KEPT)) || {}; } catch { return {}; } };
const keep = (id, blob) => { const all_ = kept(); if (blob) all_[id] = blob; else delete all_[id]; localStorage.setItem(KEPT, JSON.stringify(all_)); };
let enrolled = [], unlocked = null, requestsAgain = 0, linked = "";
const mineHere = () => enrolled.map(k => k.key_id).find(id => kept()[id]);
/* the keys themselves: once unlocked they stay in this page's memory until it is closed or the person signs out */
async function myKeys() {
  const id = mineHere(); if (!id) throw new Error("make your keys first"); if (unlocked && Keys.hex(unlocked.id) === id) return unlocked;
  const a = await ask({title: "Unlock your keys", field: "Passphrase", type: "password", yes: "Unlock"}); if (!a) return null;
  return unlocked = await Keys.unlock(kept()[id], a.value);
}
const lockKeys = () => { unlocked = null; clearTimeout(requestsAgain); };

function gateSteps(r) {
  const ol = el("ol", null, "gate"), look_ = {passed: ["verified", "good"], waiting: ["pending", "wait"], failed: ["failed", "wrong"], "not reached": ["alone", ""]};
  ol.append(...r.steps.map(s => {
    const li = el("li", null, s.state.replace(" ", "")), [name, cls] = look_[s.state]; let text = GATE[s.check] || s.check;
    if (s.check.startsWith("tree head")) text += " (" + r.signed + " of " + r.needed + ")";
    li.append(icon(name, "i " + cls), el("span", text), el("span", {passed: "Passed", waiting: "Waiting", failed: "Failed", "not reached": "Not checked yet"}[s.state], "soft")); return li;
  })); return ol;
}
const requestState = r => r.state === "ready" ? pill(r.times ? "Collected " + r.times + " of " + (r.times + r.times_left) + " times" : "Ready", "good") : r.state === "waiting" ? pill("Waiting for the witnesses", "wait") : r.state === "failed" ? pill("Refused by the gate", "wrong") : pill(ENDED[r.state] || r.state, "", "historical");

async function collect(r) {
  const keys = await myKeys(); if (!keys) return;
  const [trust, g] = [await api("/trust"), await api("/key-requests/" + r.request + "/release", {})], a = g.receipt.ack;
  // the receipt must be the one this browser signed for: same signature of the person, and the server's signature over it
  if (a?.key_id !== Keys.hex(keys.id) || g.receipt.document_id !== r.doc_id || !await Keys.genuine(g.receipt, {doc: r.doc_id, session: g.receipt.session_id, at: g.receipt.issued_at, ack: a}, trust.distributor)) throw new Error("the receipt does not fit your request; nothing was opened");
  const got = await Keys.open(keys, g.receipt, g.sealed);
  save(g.filename, g.halves ? await Keys.join(keys, g.receipt, got, g.halves) : got, "application/octet-stream"); await openRequests(); await showLog(); say("Opened with your key and saved as " + g.filename + ".");
}

async function openRequests() {
  clearTimeout(requestsAgain); if (kind === "admin") return openGateDesk();
  const usable = window.isSecureContext && crypto.subtle; $("nokeys").hidden = !!usable;
  const [mine, r, files] = await Promise.all([api("/me/keys"), api("/key-requests"), api("/files")]); enrolled = mine; const id = mineHere(), other = mine.length && !id;
  $("makekeys").hidden = !usable || !!id; $("askkey").hidden = !usable || !id; $("restorekeys").hidden = !usable || !other;
  $("keystate").replaceChildren(id ? el("p", "Your keys are in this browser, locked with your passphrase. The server knows only their public halves.") : el("p", other ? "You have keys, but not in this browser. Load your backup, or make new ones here." : "You have no keys yet. They are made in this browser and never leave it: with them you sign for a document, and only they open what is sent back."));
  if (id) { const dl = el("dl"); list(dl, [["Key ID", el("code", id)], ["Enrolled", stamp(mine.find(k => k.key_id === id).added_at)]]);
    $("keystate").append(dl, el("p", "Compare the key ID with your administrator in person once. Until then only the server says that this key is yours.", "soft"), row(copier("Copy key ID", id),
      button("Save a backup", async () => save("leaktrace-keys-" + id.slice(0, 8) + ".json", JSON.stringify(kept()[id]), "application/json"), "save"),
      button("Remove from this browser", async () => { if (await ask({title: "Remove your keys from this browser?", text: "Without a backup nobody can open what was sent to these keys, and you cannot get them back.", yes: "Remove keys", danger: true})) { keep(id); unlocked = null; await openRequests(); say("Removed. The server still knows the public halves."); } }, null, "quiet danger"))); }
  const s = $("askkey").elements.doc, open_ = files.filter(f => !f.ended && !f.look_only && !f.personal), was = route.q.doc && route.q.doc !== linked ? route.q.doc : s.value; linked = route.q.doc || ""; s.replaceChildren(...open_.map(f => new Option(f.doc_id + ": " + f.title, f.doc_id))); if (open_.some(f => f.doc_id === was)) s.value = was;
  $("onlyway").textContent = (r.only_way ? "Your organisation gives documents out in this way only. " : "") + (r.witnesses < r.needed ? "No witness is known to this server yet, so requests will wait. Tell your administrator." : "The key comes after " + many(r.needed, "witness", "witnesses") + " signed the log that holds your receipt.");
  $("requestlist").replaceChildren(...(r.requests.length ? r.requests.map(x => {
    const c = el("article", null, "ask"), h = el("div", null, "head"), t = el("div"); t.append(el("h3", x.doc_id), el("p", "Request " + x.request + ", " + brief(x.asked_at), "soft")); h.append(t, requestState(x)); c.append(h, gateSteps(x));
    if (x.state === "ready") c.append(row(button(x.times ? "Get it again" : "Get the key and open", () => collect(x), "lock", ""), el("span", many(x.times_left, "time") + " left, until " + brief(x.ends), "soft"))); return c;
  }) : [nothing("You have not asked for a key yet.", "lock")]));
  if (r.requests.some(x => x.state === "waiting")) requestsAgain = setTimeout(lookAgain, 4000);
}
/* while a request waits. A server that is away for a moment, a hidden page or an open window does not end it */
function lookAgain() {
  if (!kind || route.view !== "requests") return; const later = () => { clearTimeout(requestsAgain); requestsAgain = setTimeout(lookAgain, 4000); };
  if (document.hidden || document.querySelector("dialog[open]")) later(); else openRequests().catch(later);
}
/* the administrator's side: everybody's requests, and whether documents leave the server in this way only */
async function openGateDesk() {
  const r = await api("/key-requests"), t = el("div", null, "scroll stack"), sw = $("gateonly"); $("gatestate").replaceChildren(r.only_way ? pill("Only after the witnesses signed", "good") : pill("Also without waiting for witnesses", "wait"));
  sw.replaceChildren(button(r.only_way ? "Allow opening without waiting" : "Give documents out in this way only", async () => {
    if (await ask(r.only_way ? {title: "Allow opening without waiting?", text: "People can then open files directly again. Each opening still leaves a signed receipt in the log.", yes: "Allow"} : {title: "Give documents out in this way only?", text: "The Open button, the command line and files in LeakTrace mail then stop working for protected documents. Everybody needs their own keys and a witness that signs often.", yes: "Switch on"})) { await api("/key-requests/policy", {only_way: !r.only_way}); await openGateDesk(); await showLog(); say(r.only_way ? "Direct opening is allowed again." : "Documents now leave the server only after the witnesses signed."); } }));
  table(t, ["Request", "Person", "Document", "Asked", "Gate", "Witnesses", "Collected"], r.requests.map(x => [about("entry:" + x.request, "Entry " + x.request), about("person:" + x.account_id, x.name), about("doc:" + x.doc_id, x.doc_id, "plain mono"), stamp(x.asked_at), requestState(x), x.signed + " of " + x.needed, x.times ? x.times + ", last " + brief(x.last_at) : "no"]), "Nobody has asked for a key yet.", "lock");
  $("gatelist").replaceChildren(t);
}

/* sealed mail (sealed.py): encrypted and opened in this browser. Whose keys are whose is remembered here at first use */
const PEOPLE = "lt-people", met = () => { try { return JSON.parse(localStorage.getItem(PEOPLE)) || {}; } catch { return {}; } };
async function theirKeys(addresses) {
  const people = (await api("/mail/keys?to=" + encodeURIComponent(addresses.join(",")))).people, known = met();
  for (const p of people) {
    for (const k of p.keys) if (k.alg !== Keys.SIGN || k.kem_alg !== Keys.BOX || k.key_id !== Keys.hex(await Keys.keyId(k.alg, Keys.unhex(k.public_key)))) throw new Error("the server sent a key of " + p.name + " that this page cannot use");
    const ids = p.keys.map(k => k.key_id), before = known[p.address]; if (!ids.length) throw new Error(p.name + " has no keys yet. They make them on their Key requests page");
    const fresh = ids.filter(i => !before?.includes(i));
    if (fresh.length && !await ask({title: before ? p.name + " has a new key" : "First sealed message with " + p.name, yes: before ? "It is theirs, go on" : "Remember this key", danger: !!before,
      text: "Key ID " + fresh.map(i => i.slice(0, 16)).join(", ") + ". " + (before ? "Go on only if they told you that they made new keys. Otherwise somebody may be trying to read along." : "Ask them to read out the start of their key ID once, by phone or in person. Until then only the server says that it is theirs.")})) return null;
    known[p.address] = [...new Set([...(before || []), ...ids])];
  }
  localStorage.setItem(PEOPLE, JSON.stringify(known)); return people;
}
async function sealFor(addresses, letter) {
  enrolled = await api("/me/keys"); const keys = await myKeys(); if (!keys) return null;
  const people = await theirKeys(addresses); return people && Keys.sealMail(keys, people.flatMap(p => p.keys.map(k => Keys.unhex(k.kem_key))), letter);
}
async function unseal(m) {
  if (!m.sealed) return m;
  enrolled = await api("/me/keys"); if (!window.isSecureContext || !mineHere()) return m;
  const keys = await myKeys(), people = keys && await theirKeys([m.from.address]); if (!people) return m;
  const key = people[0].keys.find(k => k.key_id === m.sealed.from); if (!key) throw new Error("this message is signed with a key that is not one of the sender's");
  const inner = await Keys.openMail(keys, m.sealed, Keys.unhex(key.public_key));
  return {...m, opened: true, subject: inner.subject, text: inner.text, files: inner.files.map((f, n) => ({n, name: f.name, content_b64: f.content_b64, size: Math.floor(f.content_b64.length * 3 / 4), note: "the message was sealed"}))};
}
