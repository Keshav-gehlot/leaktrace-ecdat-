/* The forensic workspaces: evidence timeline, attribution graph, cryptographic inventory, audit, and the overview.
   Everything shown comes from /forensics (workspaces.py), where every state is the result of a check.
   A thing is named by a reference: entry:12, head:40, doc:DOC-A, person:3, alg:ML-DSA-87, key:…, file:central.py.
   The reference and the filters stand in the address (#timeline/entry:12?doc=DOC-A), so links, "back" and reload keep the context. */
"use strict";
const held = {};
const fetched = (name, path) => held[name] ??= api(path.startsWith("../") ? path.slice(2) : "/forensics/" + path).catch(e => { delete held[name]; throw e; });
const drop = () => { for (const k in held) delete held[k]; };
const link = (view, id, q) => { const p = new URLSearchParams(Object.entries(q || {}).filter(x => x[1])).toString(); return "#" + view + (id ? "/" + encodeURIComponent(id).replace(/%3A/g, ":") : "") + (p ? "?" + p : ""); };
const to = (href, text, cls) => { const a = el("a", text, cls); a.href = href; return a; };
const about = (ref, text, cls = "plain") => { const b = el("button", text, cls); b.type = "button"; b.onclick = () => inspect(ref); return b; };
const waiting = (n = 6) => { const d = el("div", null, "wait-lines"); d.setAttribute("role", "status"); d.setAttribute("aria-label", "Loading"); d.append(...Array.from({length: n}, () => el("i"))); return d; };
const short = h => { const c = el("code", h ? h.slice(0, 16) + "…" : "none"); if (h) c.title = h; return c; };
/* fills a box: loading lines first, then the content, or the reason why there is none and a way to try again */
async function fill(box, fn) {
  if (!box.dataset.full) box.replaceChildren(waiting());
  try { await fn(); box.dataset.full = "1"; }
  catch (e) { delete box.dataset.full; const d = nothing("This could not be loaded: " + e.message, "failed"); d.append(button("Try again", () => fill(box, fn), "renew")); box.replaceChildren(d); }
}
const span = s => { s = Math.max(0, Math.round(s)); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return d ? d + " d " + h + " h" : h ? h + " h " + m + " min" : m ? m + " min" : s + " s"; };
const day = t => new Date(t * 1000).toLocaleDateString([], {weekday: "short", day: "numeric", month: "short", year: "numeric"});
const clock = t => { const e = el("time", new Date(t * 1000).toLocaleTimeString([], {hour12: false})); e.dateTime = new Date(t * 1000).toISOString(); return e; };
const iso = t => { const d = new Date(t * 1000); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); };
const many = (n, one, more = one + "s") => n.toLocaleString() + " " + (n === 1 ? one : more);

// ---- what a record says, in words ----
const READS = {mail: "sent mail", drive: "Drive files"};
const CATEGORIES = {registration: "Registration", sharing: "Sharing", release: "Release", attribution: "Attribution", verification: "Verification", protection: "Protection and renewal", keys: "Keys", access: "Access", investigation: "Investigation", mail: "Mail", privacy: "Privacy", administration: "Administration"};
const CATICON = {registration: "document", sharing: "people", release: "copyof", attribution: "finding", verification: "verification", protection: "renew", keys: "crypto", access: "eye", investigation: "investigations", mail: "mail", privacy: "privacy", administration: "settings"};
const SELF = new Set(["access.denied", "keys.enrolled", "mail.sent", "mail.file_saved", "mail.blocked", "notice.answered", "privacy.request", "report.received", "account.connected", "user.password_set", "soc.viewed", "soc.case", "audit.checked", "web.copy_opened", "package.made"]);
const TABLES = {accounts: "People and their roles", devices: "Devices", user_tokens: "Sign-in keys", recipient_keys: "People's own keys", witnesses: "Witnesses", documents: "Documents", files: "File names", shares: "Who may open what", document_roles: "Who may open what",
  people_groups: "Groups", group_members: "Members of groups", mailboxes: "Addresses and passwords", notice_answers: "Answers to the privacy notice", settings: "Settings", hand_in_links: "Links for handing in", logins: "Sign-ins", mails: "Mail", mail_to: "Who got a mail", connections: "Connected accounts", events: "Log records"};
const SERVER = new Set(["document.released", "mail.received", "privacy.erased", "finding.reported", "finding.screen", "hint.reworded", "personal.asked", "personal.fits", "personal.together", "log.head", "web.gone", "document.committed", "key.released", "key.refused", "drive.closed", "account.disconnected", "release.person", "records.sealed", "records.changed", "records.broken"]);
/* who did it. The account of a record is often the person it is about, not the one who acted */
function actor(e) {
  if (e.state === "historical") return "erased";
  if (e.kind === "finding.device") return "Device agent" + (e.device ? " on " + e.device : "");
  if (e.kind === "finding.public" || (e.kind === "hint.reworded" && !("reported_by" in (e.detail || {})))) return "Public web scan";
  if (e.kind === "finding.mail" || e.kind === "finding.drive") return "Connected account";
  if (e.kind === "report.received" && e.detail?.via) return "Somebody with the link \u201c" + e.detail.via + "\u201d";
  if (e.kind === "personal.look") return "Witness";
  if (SERVER.has(e.kind)) return "LeakTrace server";
  if (SELF.has(e.kind)) return e.name || "Administration";
  return "Administration";
}
const subject = e => e.name && actor(e) !== e.name ? e.name : "";
function says(e) {
  const d = e.detail || {}, pct = d.containment != null ? Math.round(d.containment * 100) + "% of the fingerprint" + (d.passage ? " of one passage" : "") : "";
  switch (e.kind) {
    case "log.head": return "over " + many(e.id, "entry", "entries") + (e.witnesses.length ? ", signed by " + e.witnesses.join(", ") : ", no witness yet");
    case "document.registered": return [d.title, d.fingerprinted === false ? "no fingerprint: too little text" : "fingerprint made"].filter(Boolean).join(", ");
    case "document.roles": return (d.roles || []).join(", ") || "nobody";
    case "document.shared": case "document.unshared": return (WITH[d.kind] || "").toLowerCase() + " " + (d.kind === "person" ? e.name || d.who : d.name || d.who) + (e.kind === "document.shared" ? (d.look_only ? ", to look at only" : "") + ", " + until(d.ends) : "");
    case "group.created": case "group.deleted": case "group.member_left": return d.name || "";
    case "group.member": return [d.name, until(d.ends)].filter(Boolean).join(", ");
    case "release.person": return "entry " + d.release + (e.name ? " went to " + e.name : "");
    case "records.broken": return (d.tables || []).map(t => TABLES[t] || t).join(", ") + ": the server does not act on such rows";
    case "records.accepted": return (d.wrong || []).map(t => TABLES[t] || t).join(", ") || "nothing was wrong";
    case "records.sealed": return "a database from before 24 December 2026";
    case "document.released": return "to " + (e.name || "a person") + (d.looked ? ", to look at only" : "") + (d.signed_by_person ? ", who signed for it" : ", server's statement only");
    case "finding.device": case "finding.public": case "finding.reported": return [pct, d.path || d.source].filter(Boolean).join(", ");
    case "personal.rule": case "personal.package": return many(d.places, "place") + ", drawn by " + many((d.dealers || []).length, "witness", "witnesses") + ", experimental";
    case "personal.asked": return "";
    case "log.times_corrected": return many(d.entries.length, "record") + " said one second more than the log entry; the log was not changed";
    case "personal.compared": return [d.read + " of " + d.of + " places read", d.source].filter(Boolean).join(", ");
    case "finding.screen": return "its code is that of the page shown to " + (e.name || "a person") + ", log entry " + d.view + (d.source ? ", " + d.source : "");
    case "personal.look": return "file " + d.look.number + " for this document; signed before there was a result";
    case "personal.fits": return "the copy given to " + (e.name || "a person") + (d.number ? ", file " + d.number + " compared" : "") + ", experimental, not proof";
    case "personal.together": return "one of " + d.people + " people whose copies fit together" + (d.number ? ", file " + d.number + " compared" : "") + ", experimental, not proof";
    case "hint.reworded": return "not a match: " + (d.translated ? "perhaps a translation, " + Math.round(d.share * 100) + "% of the names and numbers of one passage that stand near each other" : Math.round(d.share * 100) + "% of the word pairs of one passage") + (d.source ? ", " + d.source : "");
    case "finding.mail": return [pct, "to " + (d.outside || []).join(", ")].join(", ");
    case "finding.drive": return [pct, d.path, d.reach === "anyone" ? "anyone with the link can open it" : "shared with " + (d.outside || []).join(", ")].filter(Boolean).join(", ");
    case "drive.closed": return "finding " + d.finding + ": " + d.why;
    case "account.connected": return [d.address, (d.reads || []).map(p => READS[p]).join(" and ")].filter(Boolean).join(", ");
    case "account.disconnected": return [d.address, d.why].filter(Boolean).join(", ");
    case "handin.link": case "handin.ended": return d.name || "";
    case "web.added": case "web.removed": return [{site: "whole site", page: "one page", search: "web search"}[d.watch], d.address].filter(Boolean).join(", ");
    case "web.gone": return d.source || "";
    case "takedown.prepared": return "finding " + d.finding + ", " + ({site: "by the site's rules", eu: "under the EU's Digital Services Act", us: "under US copyright law", in: "under India's copyright rules"}[d.law] || "") + (d.proof ? ", with a proof" : ", without a proof");
    case "takedown.sent": return "finding " + d.finding + ", to " + d.to;
    case "takedown.closed": return "finding " + d.finding + ": " + (d.result === "refused" ? "the site refused" : "withdrawn");
    case "document.committed": return many(d.count, "fingerprint") + ", as one hash";
    case "package.made": return (d.finding != null ? "finding " + d.finding : "all copies") + (d.person ? ", one person" : "") + ", " + many(d.count, "entry", "entries") + (d.encrypted_for ? ", encrypted" : "");
    case "web.copy_opened": return "finding " + d.finding;
    case "finding.identified": return "test only, never evidence";
    case "key.released": return "for entry " + d.request + ", after " + many(d.witnesses, "witness", "witnesses") + " signed" + (d.time > 1 ? ", collected for the " + d.time + (d.time === 2 ? "nd" : "rd") + " time" : "");
    case "key.refused": return "for entry " + d.request + ": " + d.why;
    case "key.policy": return d.only_way ? "only after the witnesses signed" : "also without waiting";
    case "evidence.renewed": return many((d.entries || []).length, "receipt") + " signed again with " + (d.alg || "").toUpperCase();
    case "audit.checked": return d.ok ? "everything fits" : "problems found";
    case "witness.added": return d.label || "";
    case "report.received": return many(d.matches || 0, "match", "matches") + (d.source ? ", " + d.source : "");
    case "privacy.erased": return many((d.entries || []).length, "record") + ", " + (d.why || "");
    case "soc.viewed": return [d.what, d.target].filter(x => x != null && x !== "").join(" ");
    case "soc.case": return [d.status, d.note].filter(Boolean).join(": ");
    case "notice.answered": return d.answer || "";
    case "access.denied": return {ended: "the access had ended", "look only": "may only look at it", "not shared": "not shared with them"}[d.why] || d.why || "";
    default: return "";
  }
}
const sealed = () => { const s = el("span", "encrypted with "); s.append(about("alg:AES-GCM", "AES-256-GCM", "plain mono")); return s; };
const PRIMITIVE = {ae: "authenticated encryption", kem: "key encapsulation", signature: "signature", hash: "hash", kdf: "key derivation", xof: "hash of any length", mac: "message authentication", pke: "public-key encryption"};
const gap = m => (m.length === 1 ? "entry " : "entries ") + plainly(m);
const plainly = v => Array.isArray(v) ? v.length > 12 ? v.slice(0, 12).join(", ") + " and " + (v.length - 12) + " more" : v.map(plainly).join(", ") : v && typeof v === "object" ? Object.entries(v).map(([k, x]) => k.replace(/_/g, " ") + " " + plainly(x)).join(", ") : v === true ? "yes" : v === false ? "no" : String(v ?? "");
/* a counted comparison is a record of its own inside the details: its fields get their own lines */
const fields = d => Object.entries(d || {}).flatMap(([k, v]) => k === "look" ? fields(v) : [[k[0].toUpperCase() + k.slice(1).replace(/_/g, " "), (k === "seen_at" || k === "sent_at" || k === "at") && v ? stamp(v) : typeof v === "string" && /^[0-9a-f]{33,}$/.test(v) ? short(v) : k === "previous" && !v ? "none, this is the first" : plainly(v)]]);
/* records and signed heads in one order; a head stands right after the last entry it covers */
function inOrder(r) {
  return r.all ??= [...r.records.map(e => ({...e, ref: "entry:" + e.id, at_: e.id})), ...r.heads.map(h => ({...h, ref: "head:" + h.id, at_: h.id - .5}))].sort((a, b) => a.at - b.at || a.at_ - b.at_);
}
const hay = e => e.hay ??= [word(e.kind), e.kind, e.doc_id, e.name, e.device, actor(e), says(e), e.id, e.root, plainly(e.detail)].join(" ").toLowerCase();
function fits(e, q) {
  return (!q.cat || e.category === q.cat) && (!q.state || e.state === q.state) && (!q.doc || e.doc_id === q.doc) && (!q.person || String(e.account_id) === q.person) && (!q.kind || e.kind === q.kind)
    && (!q.from || iso(e.at) >= q.from) && (!q.to || iso(e.at) <= q.to) && (!q.q || q.q.toLowerCase().split(/\s+/).every(w => hay(e).includes(w)));
}

// ---- filters: their values live in the address ----
function filters(box, spec, change) {
  const q = route.q, key = JSON.stringify(spec);
  if (box.dataset.key !== key) {
    box.dataset.key = key; box.className = "filters";
    box.replaceChildren(...spec.map(([name, text, options]) => {
      const l = el("label", text), i = el(Array.isArray(options) ? "select" : "input"); i.name = name;
      if (Array.isArray(options)) i.append(new Option("All", ""), ...options.map(([v, t]) => new Option(t, v))); else { i.type = options; if (options === "search") { l.className = "find"; i.placeholder = "Name, document, hash or entry number"; } }
      let t; const set = () => { clearTimeout(t); setQ({[name]: i.value}); clear.hidden = !spec.some(s => route.q[s[0]]); box.change(); };
      i.addEventListener(options === "search" ? "input" : "change", () => { clearTimeout(t); t = setTimeout(set, options === "search" ? 140 : 0); }); l.append(i); return l;
    }));
    const clear = button("Clear", async () => { setQ(Object.fromEntries(spec.map(s => [s[0], ""]))); box.querySelectorAll("input,select").forEach(i => i.value = ""); clear.hidden = true; box.change(); }, "close"), out = el("span", null, "out"); out.setAttribute("role", "status");
    clear.className = "quiet clear"; box.append(clear, out);
  }
  box.change = change; box.querySelectorAll("input,select").forEach(i => { if (document.activeElement !== i) i.value = q[i.name] || ""; });
  box.querySelector(".clear").hidden = !spec.some(s => q[s[0]]);
}
const found = (box, text) => { box.querySelector(".out").textContent = text; };
const STATEOPT = Object.entries(STATES).map(([k, v]) => [k, v[0]]);
const docOptions = r => [...new Set([...r.docs, ...r.records.map(e => e.doc_id).filter(Boolean)])].sort().map(d => [d, d]);
const personOptions = r => Object.entries(r.people).sort((a, b) => a[1].localeCompare(b[1]));

// ---- how much is on record, and in which state ----
function stateBar(counts, view) {
  const box = el("div", null, "states"), bar = el("div", null, "bar"), key = el("div", null, "key"), total = Object.values(counts).reduce((a, b) => a + b, 0) || 1; bar.setAttribute("aria-hidden", "true");
  for (const s of Object.keys(STATES)) {
    const n = counts[s] || 0; if (n) { const i = el("i", null, s); i.style.flexGrow = n / total; bar.append(i); }
    const p = statePill(s), b = el("b"); count(b, n); p.lastChild.replaceWith(b, " " + STATES[s][0].toLowerCase()); if (view) { const a = to(link(view, "", {state: s}), ""); a.append(p); key.append(a); } else key.append(p);
  }
  box.append(bar, key); move([...bar.children], {scaleX: {from: 0}, duration: 520, ease: soft}); return box;
}
const tally = es => es.reduce((c, e) => (c[e.state]++, c), {verified: 0, pending: 0, failed: 0, historical: 0});
const MEANING = "Recorded means an event was written to the log. Verified means it was checked just now: the stored record still gives its log entry, and a log head signed by enough witnesses covers it.";
function provenance(r) {
  const p = el("div", null, "source"), add = (a, b) => { const s = el("span"); s.append(el("b", a), " " + b); p.append(s); };
  add("Source", "log entries " + (r.size ? r.start + " to " + (r.size - 1) : "none yet")); add("Checked", when(r.checked)); add("Covered by witnesses", r.covered + " of " + r.size + " (" + r.k + " needed)"); return p;
}
async function theRecords() { const r = await fetched("records", "records"); r.checked ??= Date.now() / 1000; showState(r); return r; }
/* Of a long log only the newest records are here. What one person, one document or the cases have in the whole log is asked for by itself, so nobody takes a part for all of it. */
async function recordsOf(r, q = route.q) {
  const w = new URLSearchParams(["person", "doc", "cases"].filter(x => q[x]).map(x => [x, q[x]])).toString(); if (!w || !r.start) return r;
  const own = await fetched("records?" + w, "records?" + w); own.checked ??= Date.now() / 1000; own.only = w; return own;
}
const newestOnly = r => r.start ? " in the newest records" : "";
const noneFits = (r, n, what) => !n && !r.only ? "Nothing is on record yet." : r.start ? "No " + what + " among the newest " + n.toLocaleString() + " fits these filters. Older ones are not loaded yet." : "No " + what + " fits these filters.";
async function older(r) {
  const got = await api("/forensics/records?before=" + r.start + (r.only ? "&" + r.only : "")); r.records = [...got.records, ...r.records]; r.heads = [...got.heads, ...r.heads]; r.missing = [...got.missing, ...r.missing]; r.start = got.start; delete r.all; return got.records;
}
function band(es, change) {
  const box = el("div", null, "band"), cols = el("div", null, "cols"), ends = el("div", null, "ends"); if (!es.length) return box;
  const first = es[0].at, last = Math.max(es.at(-1).at, first + 60), n = Math.min(72, Math.max(12, Math.floor(innerWidth / 18))), step = (last - first) / n, b = Array.from({length: n}, () => ({verified: 0, historical: 0, pending: 0, failed: 0}));
  es.forEach(e => b[Math.min(n - 1, Math.floor((e.at - first) / step))][e.state]++);
  const top = Math.max(...b.map(c => c.verified + c.historical + c.pending + c.failed)), mid = el("span"), rest = innerWidth > 700 ? "Drag across the bars to choose a time range." : "";
  cols.setAttribute("aria-hidden", "true"); cols.append(...b.map((c, i) => { const d = el("div"); d.dataset.i = i; for (const s in c) if (c[s]) { const x = el("i", null, s); x.style.height = Math.max(3, c[s] / top * 56) + "px"; d.append(x); } return d; }));
  const a = i => first + i * step, tell = i => { const c = b[i], parts = Object.keys(c).filter(s => c[s]).map(s => c[s] + " " + STATES[s][0].toLowerCase()); mid.textContent = day(a(i)) + ": " + (parts.join(", ") || "nothing"); };
  mid.textContent = change ? rest : ""; ends.append(el("time", iso(first)), mid, el("time", iso(last))); box.append(cols, ends);
  let from = null; const at = e => { const d = document.elementFromPoint(e.clientX, cols.getBoundingClientRect().top + 30)?.closest(".cols>div"); return d ? +d.dataset.i : null; };
  const paint = (x, y) => [...cols.children].forEach((d, i) => d.classList.toggle("in", x != null && i >= Math.min(x, y) && i <= Math.max(x, y)));
  cols.onpointermove = e => { const i = at(e); if (i == null) return; tell(i); if (from != null) paint(from, i); }; cols.onpointerleave = () => { if (from == null) mid.textContent = change ? rest : ""; };
  if (change) { cols.onpointerdown = e => { from = at(e); if (from != null) { cols.setPointerCapture(e.pointerId); paint(from, from); } };
    cols.onpointerup = e => { if (from == null) return; const i = at(e) ?? from, x = Math.min(from, i), y = Math.max(from, i); from = null; change(iso(a(x)), iso(a(y + 1) - 1)); }; cols.onpointercancel = () => { from = null; paint(null); }; }
  else cols.style.cursor = "default";
  move([...cols.querySelectorAll("i")], {scaleY: {from: 0}, duration: 480, ease: soft, delay: still() ? 0 : A.stagger(5)}); return box;
}

// ---- A. evidence timeline ----
let page = 80, seen = null; const opened = new Set();
async function openTimeline() {
  await fill($("tlbody"), async () => {
    const newest = await theRecords(), r = await recordsOf(newest), all_ = inOrder(r), spec = [["q", "Search", "search"], ["cat", "Event type", Object.entries(CATEGORIES)], ["doc", "Document", docOptions(newest)], ["person", "Person", personOptions(newest)], ["state", "Verification", STATEOPT], ["from", "From", "date"], ["to", "To", "date"]];
    const fresh = new Set(seen == null ? [] : all_.filter(e => e.at_ > seen).map(e => e.ref)); seen = all_.reduce((m, e) => Math.max(m, e.at_), seen ?? -1); page = Math.max(80, page);
    const again_ = () => { page = 80; if (newest.start) run(openTimeline); else paint(true); };          // another person or document: other records of a long log
    const paint = first => {
      const es = all_.filter(e => fits(e, route.q)).reverse(), ul = el("ol", null, "events"); let last = null;
      for (const e of es.slice(0, page)) {
        if (!last || iso(last.at) !== iso(e.at)) ul.append(el("li", day(e.at), "day"));
        else if (last.at - e.at >= 900) { const g = el("li", null, "gap"); g.append(el("span"), el("i"), el("span", span(last.at - e.at) + " between")); ul.append(g); }
        ul.append(event(e)); last = e;
      }
      if (!es.length) ul.append(nothing(noneFits(r, all_.length, "event"), "timeline"));
      const foot = el("div", null, "row"); if (es.length > page) foot.append(button("Show " + Math.min(80, es.length - page) + " more", async () => { page += 80; paint(); }, "down"));
      else if (r.start > 0) foot.append(button("Load older records", async () => { await older(r); await openTimeline(); }, "historical"));
      found($("tlfilters"), many(es.length, "event") + (r.start ? " of the newest " : " of ") + all_.length.toLocaleString());
      $("tlbody").replaceChildren(band(all_, (a, b) => { setQ({from: a, to: b}); filters($("tlfilters"), spec, again_); again_(); }), provenance(r), ul, foot);
      if (r.missing.length) $("tlbody").prepend(alarm("Missing from the log: " + gap(r.missing) + "."));
      const li = [...ul.querySelectorAll(".ev")]; if (fresh.size && !first) { const x = li.filter(n => fresh.has(n.dataset.ref)); enter(x, -10, 60); x.forEach(n => changed(n)); fresh.clear(); } else if (first) enter(li.slice(0, 24), 6, 16);
    };
    filters($("tlfilters"), spec, again_); paint(!$("tlbody").dataset.full);
  });
}
const alarm = text => { const p = pill(text, "wrong"); p.style.whiteSpace = "normal"; p.setAttribute("role", "alert"); return p; };
function event(e) {
  const li = el("li", null, "ev"), node = el("span", null, "node"), what = el("div", null, "what"), top = el("button", null, "top"), meta = el("div", null, "meta"), more = el("div", null, "more"), inner = el("div"); li.dataset.state = e.state; li.dataset.ref = e.ref;
  node.append(icon(CATICON[e.category])); top.type = "button"; top.setAttribute("aria-expanded", "false"); top.append(el("b", word(e.kind), e.category === "attribution" ? "lead" : ""), ...(e.doc_id ? [el("code", e.doc_id)] : []), el("span", says(e)));
  meta.append(el("span", (e.source === "heads" ? "Signed head " : "Entry ") + e.id, "mono"), el("span", CATEGORIES[e.category]), el("span", "by " + actor(e)), ...(subject(e) && e.kind !== "document.released" ? [el("span", "about " + subject(e))] : [])); more.append(inner);
  top.onclick = () => { const on = li.classList.toggle("open"); top.setAttribute("aria-expanded", on); opened[on ? "add" : "delete"](e.ref); if (!on || inner.childElementCount) return;
    const box = el("div", null, "box"), dl = el("dl"); list(dl, [["Status", e.why], ["Recorded", when(e.at)], ["Kind", el("code", e.kind)], ["Source", e.source === "heads" ? "signed log head over " + e.id + " entries" : "log entry " + e.id], ...(e.root ? [["Root", short(e.root)], ["Algorithm", e.algorithm.toUpperCase()]] : []), ...fields(e.detail)]);
    box.append(dl, row(button("All checks", async () => inspect(e.ref), "verified"), ...(e.doc_id ? [to(link("graph", "", {doc: e.doc_id}), "Show in the graph", "button quiet")] : []), ...(e.related?.length ? [el("span", "Belongs to"), ...e.related.slice(0, 6).map(i => about("entry:" + i, "entry " + i))] : []))); inner.append(box); };
  what.append(top, meta, more); li.append(clock(e.at), node, what, statePill(e.state)); if (opened.has(e.ref)) { opened.delete(e.ref); top.onclick(); } return li;
}

// ---- B. attribution graph ----
const TYPES = {document: ["Documents", "document", "round-rectangle"], fingerprint: ["Fingerprints", "fingerprint", "hexagon"], copy: ["Copies", "copyof", "round-tag"], recipient: ["Recipients", "recipient", "ellipse"], watermark: ["Watermark commitments", "watermark", "diamond"], attribution: ["Findings", "finding", "round-diamond"], verification: ["Signed heads", "verification", "octagon"]};
const LANE = {fingerprint: 0, document: 1, copy: 2, attribution: 2, watermark: 3, recipient: 4, verification: 5}, WIDE = [0, .19, .52, .7, .86, 1];
const library = () => library.got ??= new Promise((ok, no) => { const s = el("script"); s.src = "/web/cytoscape.min.js"; s.onload = ok; s.onerror = () => { library.got = null; no(new Error("the graph library did not load")); }; document.head.append(s); });
function graphStyle() {
  const c = Object.fromEntries(["ink", "soft", "mute", "card", "bg", "lift", "edge", "accent", "glow", "copper", "bad", "warn", "press"].map(n => [n, colour(n)]));
  const pic = (name, stroke) => "data:image/svg+xml," + encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="${stroke}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${ICONS[name]}"/></svg>`);
  return [{selector: "node", style: {width: 26, height: 26, "background-color": c.card, "border-width": 1.5, "border-color": c.edge, label: "data(label)", color: c.soft, "font-family": "Geist, sans-serif", "font-size": 13, "text-valign": "bottom", "text-margin-y": 3, "text-wrap": "ellipsis", "text-max-width": 150, "min-zoomed-font-size": 6, "text-background-color": c.bg, "text-background-opacity": .85, "text-background-padding": 2, "background-width": 14, "background-height": 14, "background-image-containment": "over", "overlay-opacity": 0, "transition-property": "opacity, border-color, border-width", "transition-duration": "180ms"}},
    ...Object.entries(TYPES).map(([t, [, i, shape]]) => ({selector: `node[type="${t}"]`, style: {shape, "background-image": pic(i, t === "attribution" ? c.copper : c.ink)}})), ...["use", "algorithm", "inner"].map(t => ({selector: `node[type="${t}"]`, style: {shape: "round-rectangle", width: 200, height: t === "use" ? 42 : 32, "text-valign": "center", "text-margin-y": 0, color: c.ink, "text-max-width": 186, "text-wrap": t === "use" ? "wrap" : "ellipsis", "text-background-opacity": 0, "font-family": t === "use" ? "Geist, sans-serif" : "Mono, monospace", "font-size": 12.5, "background-color": t === "use" ? c.lift : c.card}})),
    {selector: 'node[type="fingerprint"]', style: {"text-halign": "left", "text-valign": "center", "text-margin-y": 0, "text-margin-x": -7, "font-family": "Mono, monospace", "font-size": 11.5}}, {selector: 'node[type="recipient"],node[type="verification"],node[type="copy"],node[type="attribution"],node[type="watermark"]', style: {"text-halign": "right", "text-valign": "center", "text-margin-y": 0, "text-margin-x": 7}},
    {selector: 'node[type="attribution"]', style: {"border-color": c.copper}}, {selector: 'node[state="verified"][type!="attribution"]', style: {"border-color": c.accent}}, {selector: 'node[state="pending"]', style: {"border-style": "dashed"}}, {selector: 'node[state="failed"]', style: {"border-color": c.bad, "border-style": "dotted", "border-width": 3}}, {selector: 'node[state="ends"]', style: {"border-color": c.warn, "border-style": "dashed"}},
    {selector: "edge", style: {width: 1.2, "line-color": c.edge, "target-arrow-color": c.edge, "target-arrow-shape": "triangle", "arrow-scale": .7, "curve-style": "bezier", "font-family": "Geist, sans-serif", "font-size": 12, color: c.ink, "text-background-color": c.bg, "text-background-opacity": .92, "text-background-padding": 3, "text-rotation": "autorotate", "overlay-opacity": 0, "transition-property": "opacity", "transition-duration": "180ms"}}, {selector: "edge[?same]", style: {"curve-style": "unbundled-bezier", "control-point-distances": 130, "control-point-weights": .5, "source-endpoint": "90deg", "target-endpoint": "90deg"}},
    {selector: 'edge[state="verified"]', style: {"line-color": c.accent, "target-arrow-color": c.accent, width: 1.8}}, {selector: 'edge[state="attribution"]', style: {"line-color": c.copper, "target-arrow-color": c.copper, "line-style": "dashed", width: 1.6}}, {selector: 'edge[state="failed"]', style: {"line-color": c.bad, "target-arrow-color": c.bad, "line-style": "dotted", width: 2.6}},
    {selector: ".far", style: {opacity: .16}}, {selector: "edge.near", style: {label: "data(label)", "z-index": 9}}, {selector: "node.near", style: {color: c.ink}}, {selector: "node.picked", style: {"border-width": 4, "border-color": c.glow, "border-style": "solid"}}];
}
/* a canvas with zoom, pan, drag, highlight and buttons that do the same from the keyboard */
async function plot(box, elements, place, pick) {
  await library(); await Promise.all([document.fonts?.load("13px Geist"), document.fonts?.load("13px Mono")]); const old = box.cy, was = old ? Object.fromEntries(old.nodes().map(n => [n.id(), n.position()])) : {};
  if (old) old.destroy(); else { const host = el("div", null, "cy"), tools = el("div", null, "tools"), tool = (i, t, f) => { const b = button("", async () => f(), i, "icon"); b.title = b.ariaLabel = t; b.lastChild.remove(); return b; }, zoom = f => box.cy.animate({zoom: {level: box.cy.zoom() * f, renderedPosition: {x: box.clientWidth / 2, y: box.clientHeight / 2}}}, {duration: still() ? 0 : 200});
    tools.append(tool("zoomin", "Zoom in", () => zoom(1.35)), tool("zoomout", "Zoom out", () => zoom(1 / 1.35)), tool("fit", "Show everything", () => box.cy.animate({fit: {padding: 30}}, {duration: still() ? 0 : 320})), tool("renew", "Put the nodes back in order", () => box.place())); box.prepend(host, tools); let wide = 0, later; new ResizeObserver(() => { clearTimeout(later); later = setTimeout(() => { const cy = box.cy; if (!cy || !box.clientWidth || Math.abs(box.clientWidth - wide) < 8) return; const first = !wide; wide = box.clientWidth; cy.resize(); if (first) return; const n = cy.nodes(".picked"); if (n.nonempty()) cy.animate({fit: {eles: n.closedNeighborhood(), padding: 56}}, {duration: still() ? 0 : 320, complete: () => { if (cy.zoom() > 1.3) cy.animate({zoom: 1.3, center: {eles: n.closedNeighborhood()}}, {duration: 0}); }}); else box.place(true); }, 160); }).observe(box); }
  const cy = box.cy = cytoscape({container: box.querySelector(".cy"), elements, style: graphStyle(), minZoom: .12, maxZoom: 3, boxSelectionEnabled: false, layout: {name: "preset"}});
  box.place = quiet => { const pos = place(cy.nodes(), box.clientWidth / box.clientHeight, box.clientWidth); if (quiet || still()) { cy.nodes().positions(n => pos[n.id()]); cy.fit(undefined, 30); } else cy.layout({name: "preset", positions: n => pos[n.id()], animate: true, animationDuration: 480, animationEasing: "ease-out-cubic", fit: true, padding: 30}).run(); };
  if (Object.keys(was).length && cy.nodes().some(n => was[n.id()])) { cy.nodes().positions(n => was[n.id()] || {x: 0, y: 0}); box.place(); } else { box.place(true); if (!still()) { cy.elements().style("opacity", 0); cy.nodes().forEach((n, i) => n.delay(Math.min(500, i * 9)).animate({style: {opacity: 1}}, {duration: 260, complete: () => n.removeStyle("opacity")})); cy.edges().delay(260).forEach(e => e.animate({style: {opacity: 1}}, {duration: 320, complete: () => e.removeStyle("opacity")})); } }
  box.light = id => { cy.elements().removeClass("far near picked"); const n = id ? cy.getElementById(id) : cy.collection(); if (n.empty()) return false; const near = n.closedNeighborhood(); cy.elements().addClass("far"); near.removeClass("far").addClass("near"); n.addClass("picked"); return true; };
  box.show = id => { if (box.light(id)) cy.animate({center: {eles: cy.getElementById(id)}, zoom: Math.max(1, cy.zoom())}, {duration: still() ? 0 : 420, easing: "ease-out-cubic"}); };
  cy.on("tap", "node", e => { box.light(e.target.id()); pick(e.target.data()); }); cy.on("tap", "edge", e => { const d = e.target.data(); cy.elements().addClass("far").removeClass("near picked"); e.target.union(e.target.connectedNodes()).removeClass("far").addClass("near"); if (d.record != null) pick({ref: "entry:" + d.record}); }); cy.on("tap", e => { if (e.target === cy) box.light(null); });
  cy.on("mouseover", "node,edge", () => box.style.cursor = "pointer"); cy.on("mouseout", "node,edge", () => box.style.cursor = "");
  return cy;
}
/* lanes from left to right; inside a lane the nodes stand near what they are connected to */
function lanes(lane, wide, gap, beside) {
  return (nodes, aspect, room) => {
    const y = {}, pos = {}, spread = (ns, want) => { const s = ns.map(n => [n, want(n)]).sort((a, b) => a[1] - b[1] || (a[0].id() < b[0].id() ? -1 : 1)); let last = -1e9; const got = s.map(([n, w]) => [n, last = Math.max(w, last + gap)]), off = s.length ? got.reduce((a, g, i) => a + g[1] - s[i][1], 0) / s.length : 0; got.forEach(([n, v]) => y[n.id()] = v - off); };
    const by = {}; nodes.forEach(n => (by[lane[n.data("type")]] ??= []).push(n)); const order = Object.keys(by).map(Number).sort((a, b) => by[b].length - by[a].length), mean = n => { const v = n.neighborhood("node").map(m => y[m.id()]).filter(v => v != null); return v.length ? v.reduce((a, b) => a + b) / v.length : 0; };
    if (!order.length) return pos; const root = by[order[0]].sort((a, b) => String(a.data("sort") ?? a.id()).localeCompare(String(b.data("sort") ?? b.id()), undefined, {numeric: true})); root.forEach((n, i) => y[n.id()] = (i - (root.length - 1) / 2) * gap);
    const rest = order.slice(1).sort((a, b) => Math.abs(a - order[0]) - Math.abs(b - order[0])); for (const l of rest) spread(by[l], mean); const ys = Object.values(y), w = Math.max(room < 560 ? 330 : 620, Math.min(1500, (Math.max(...ys) - Math.min(...ys) + 2 * gap) * aspect - beside)); nodes.forEach(n => pos[n.id()] = {x: wide[lane[n.data("type")]] * w, y: y[n.id()]}); return pos;
  };
}
const WORST = ["failed", "pending", "verified", "structural"];
/* the same document handed to the same person many times becomes one node that says how often */
function fold(g) {
  const copies = g.nodes.filter(n => n.type === "copy"), at = {}; if (copies.length <= 36) return g;
  for (const e of g.edges) { if (e.source.startsWith("doc:") && e.target.startsWith("copy:")) (at[e.target] ??= {}).doc = e.source; if (e.source.startsWith("copy:") && e.target.startsWith("person:")) (at[e.source] ??= {}).person = e.target; }
  const groups = {}, name = {}; for (const c of copies) { const a = at[c.id] || {}, k = "copies:" + a.doc + ":" + a.person; (groups[k] ??= []).push(c); name[c.id] = k; }
  const nodes = [...g.nodes.filter(n => n.type !== "copy"), ...Object.entries(groups).map(([k, cs]) => cs.length === 1 ? {...cs[0], id: k, one: cs[0].id} : {id: k, type: "copy", label: cs.length + " copies", many: cs, state: WORST.find(s => cs.some(c => c.state === s))})], seen = {};
  for (const e of g.edges) { const s = name[e.source] || e.source, t = name[e.target] || e.target, k = s + ">" + t, o = seen[k]; if (!o) seen[k] = {...e, id: k, source: s, target: t, n: 1}; else { o.n++; o.record = null; o.state = ["failed", "attribution", "structural", "verified"].find(x => x === o.state || x === e.state); if (!o.label.endsWith(")")) o.label = o.label.replace(" and signed by", " by"); } }
  return {...g, nodes, edges: Object.values(seen), folded: copies.length};
}
const refOf = n => n.ref || (n.type === "document" ? "doc:" + n.label : n.type === "recipient" ? n.id : n.type === "fingerprint" ? "doc:" + n.doc_id : n.type === "verification" ? "head:" + n.size : n.record != null ? "entry:" + n.record : null);
let hiddenTypes = new Set(["verification"]);
async function openGraph() {
  const q = route.q, key = "graph " + (q.doc || "") + " " + (q.person || "");
  await fill($("gbody"), async () => {
    const [g, docs, r] = await Promise.all([fetched(key, "graph?doc=" + encodeURIComponent(q.doc || "") + "&person=" + (q.person || 0)), fetched("documents", "documents"), theRecords()]), f = fold(g);
    filters($("gfilters"), [["doc", "Document", docs.map(d => [d.doc_id, d.doc_id + ": " + d.title])], ["person", "Recipient", personOptions(r)]], () => run(openGraph));
    let canvas = $("canvas"), find = $("gfind"); if (!canvas) {
      canvas = el("div", null, "canvas"); canvas.id = "canvas"; const legend = el("div", null, "lanes"); legend.append(...[["verified", "verified relationship"], ["attribution", "attribution lead"], ["", "on record, structural"], ["failed", "failed check"]].map(([c, t]) => { const s = el("span"); s.append(el("i", null, c), t); return s; })); canvas.append(legend);
      const l = el("label", "Find in the graph", "find"), names = el("datalist"); find = el("input"); find.id = "gfind"; find.type = "search"; names.id = "gnames"; find.setAttribute("list", "gnames"); find.placeholder = "Document, person or entry"; l.append(find, names); $("gfilters").insertBefore(l, $("gfilters").querySelector(".clear"));
      const kinds = el("div", null, "kinds"), rel = el("details"), sum = el("summary", "Relationships as a table"), box = el("div", null, "scroll stack"); kinds.id = "gkinds"; kinds.setAttribute("aria-label", "Shown in the graph"); rel.append(sum, box); box.id = "grel"; $("gbody").replaceChildren(kinds, canvas, el("div", null, "source"), rel); $("gbody").children[2].id = "gsource";
    }
    const draw_ = async () => {
      const ns = f.nodes.filter(n => !hiddenTypes.has(n.type)), ids = new Set(ns.map(n => n.id)), es = f.edges.filter(e => ids.has(e.source) && ids.has(e.target)), here = Object.fromEntries(f.nodes.map(n => [n.id, n]));
      if (!f.nodes.length) { canvas.cy?.destroy(); delete canvas.cy; $("gbody").replaceChildren(nothing("No document is registered yet, so there is nothing to connect.", "graph")); delete $("gbody").dataset.full; return; }
      const of_ = {}, to_ = {}; f.edges.forEach(e => { if (e.source.startsWith("doc:")) of_[e.target] ??= e.source.slice(4); if (e.source.startsWith("print:")) of_[e.target] ??= e.source.slice(6); if (e.target.startsWith("person:")) to_[e.source] ??= here[e.target]?.label; });
      await plot(canvas, [...ns.map(n => ({data: {...n, sort: (of_[n.id] || n.label) + " " + (n.type === "attribution" ? "~" : "") + (to_[n.id] || "") + " " + (n.record ?? "")}})), ...es.map(e => ({data: e}))], lanes(LANE, WIDE, 36, 260), n => { if (n.many) group_(n, here); else { const ref = refOf(n.one ? {...n, id: n.one} : n); if (ref) inspect(ref); } });
      $("gkinds").replaceChildren(...Object.entries(TYPES).map(([t, [text, i]]) => { const c = f.nodes.filter(n => n.type === t).length, b = el("button"); b.type = "button"; b.append(icon(i), text + " " + c); b.disabled = !c; b.setAttribute("aria-pressed", !!c && !hiddenTypes.has(t)); b.onclick = () => { hiddenTypes.has(t) ? hiddenTypes.delete(t) : hiddenTypes.add(t); run(draw_); }; return b; }));
      $("gnames").replaceChildren(...ns.map(n => { const o = el("option"); o.value = n.label; o.label = TYPES[n.type][0].replace(/s$/, ""); return o; }));
      find.onchange = () => { const n = ns.find(n => n.label.toLowerCase() === find.value.trim().toLowerCase()) || ns.find(n => find.value.trim() && n.label.toLowerCase().includes(find.value.trim().toLowerCase())); if (n) { canvas.show(n.id); const ref = refOf(n.one ? {...n, id: n.one} : n); if (ref) inspect(ref); } else canvas.light(null); };
      table($("grel"), ["From", "Relationship", "To", "Status", "Record"], es.slice(0, 400).map(e => [here[e.source].label, e.n > 1 ? e.label + " (" + e.n + " times)" : e.label, here[e.target].label, e.state === "verified" ? statePill("verified") : e.state === "failed" ? statePill("failed") : e.state === "attribution" ? pill("Attribution lead", "lead", "finding") : pill("On record", "", "alone"), e.record != null ? about("entry:" + e.record, "Entry " + e.record) : ""]), "No relationships.");
      const s = [["Source", "receipts and findings on record"], ["Drawn", many(ns.length, "node") + ", " + many(es.length, "relationship")]]; if (f.folded) s.push(["Grouped", f.folded + " copies, by document and person. Choose a document to see each one"]); if (g.more) s.push(["Shown", "the newest " + g.newest + " records. Choose a document or a person for the rest"]);
      $("gsource").replaceChildren(...s.map(([a, b]) => { const x = el("span"); x.append(el("b", a), " " + b); return x; })); found($("gfilters"), "");
      const now = route.id; if (now) light(now);
    }; canvas.again = draw_; await draw_();
  });
}
function light(ref) { const c = $("canvas"); if (!c?.cy) return; const n = c.cy.nodes().filter(n => refOf(n.data()) === ref || n.data("many")?.some(m => "entry:" + m.record === ref))[0]; if (n) c.light(n.id()); }
function group_(n, here) { panel("Copies", n.label, statePill(n.state === "structural" ? "pending" : n.state), [part("Each copy", near(n.many.map(c => ({id: c.record, at: c.at, kind: "document.released", state: c.state}))))]); }
addEventListener("lt-theme", () => { for (const id of ["canvas", "depmap"]) $(id)?.cy?.style(graphStyle()); });

// ---- C. cryptographic inventory ----
const FAMILY = {"post-quantum": "Post-quantum", "symmetric": "Symmetric", "hash": "Hash", "key derivation": "Key derivation", "public key, before post-quantum": "Public key, before post-quantum"};
const nistPill = n => n.status === "ends" ? pill("NIST: " + n.words, "wait", "calendar") : n.status === "no end date" ? pill("No end date from NIST", "", "check") : pill("Not in NIST's report", "", "alone");
const words_ = ns => { const s = el("span", null, "names"); s.append(...ns.map(n => el("code", n))); return s; };
async function openCrypto() {
  const tab = route.q.tab || "overview", box = $("cbody_" + tab); if (!box) return;
  await fill(box, async () => {
    const c = await fetched("crypto", "crypto"), by = Object.fromEntries(c.algorithms.map(a => [a.name, a])); ({overview: cryptoOverview, algorithms: algorithmTable, map: dependencyMap, components: components, lifecycle: lifecycle, keys: keyTable})[tab]?.(box, c, by);
  });
}
function cryptoOverview(box, c, by) {
  const used = c.algorithms.filter(a => a.used.length), ends = c.algorithms.filter(a => a.nist.status === "ends"), quiet = c.algorithms.filter(a => a.nist.status === "not in the report"), today = iso(Date.now() / 1000), dated = c.algorithms.filter(a => a.trusted_until), past = dated.filter(a => a.trusted_until <= today);
  const asym = c.keys.filter(k => by[k.algorithm] && ["post-quantum", "public key, before post-quantum"].includes(by[k.algorithm].family)), pq = asym.filter(k => by[k.algorithm].family === "post-quantum"), names = as => as.length ? as.flatMap((a, i) => [i ? ", " : "", about("alg:" + a.name, a.name)]) : ["none"], facts_ = el("div", null, "facts"), wrap = (...x) => { const p = el("p", null, "soft"); p.append(...x); return p; };
  const fact = (n, title, ...x) => { const d = el("div"), b = el("b", n, "n"); d.append(b, el("h3", title), wrap(...x)); return d; }, nist = to(c.url, "NIST IR 8547"); nist.target = "_blank"; nist.rel = "noopener";
  facts_.append(fact(used.length + " of " + c.algorithms.length, "Algorithms at work here", "The others are in the program but protect nothing on this server now."), fact(asym.length ? pq.length + " of " + asym.length : "0", "Signing and delivery keys that are post-quantum", ...(asym.length === pq.length ? ["ML-DSA, SLH-DSA and ML-KEM only."] : ["Before post-quantum: ", plainly([...new Set(asym.filter(k => !pq.includes(k)).map(k => k.algorithm))])])),
    fact(ends.length, "With an end date from NIST", "In ", nist, ": ", ...names(ends)), fact(quiet.length, "Not in NIST's report", ...names(quiet), ". That is no statement that they are safe or unsafe."), fact(dated.length + " of " + c.algorithms.length, "With a date set by the administrator", past.length ? "No longer trusted here: " : "None has passed.", ...(past.length ? names(past) : [])),
    fact(c.renewal.configured ? c.renewal.renewed + " of " + c.renewal.receipts : "0", "Receipts renewed", c.renewal.configured ? c.renewal.lapsed ? pill(c.renewal.lapsed + " can no longer be trusted", "wrong") : "None has run past the date of its algorithms." : "No dates are set, so nothing can become due."));
  const flow = (title, text, steps) => { const d = el("section"), ol = el("ol", null, "flow"); d.style.cssText = "display:grid;gap:10px"; ol.append(...steps.map(([a, b, alg]) => { const li = el("li"), s = el("div", null, "step"); s.append(el("span", a), alg ? about("alg:" + alg, b, "plain mono") : el("span", b, "mute")); li.append(s); return li; })); d.append(el("h3", title), el("p", text, "soft"), ol); return d; };
  const kem = c.keys.find(k => k.what.startsWith("Opens"))?.algorithm || "ML-KEM-1024", n = name => (by["AES-GCM"]?.used.find(u => u.what.startsWith(name))?.n || 0);
  box.replaceChildren(facts_, flow("A document at rest", many(n("documents"), "document") + " and " + many(n("messages"), "message") + " are stored this way.", [["Content", "AES-256-GCM", "AES-GCM"], ["Key of this file", "AES-256-GCM", "AES-GCM"], ["Master key", "key folder, never shown"]]),
    flow("A copy for one person", many(n("copies"), "copy", "copies") + " went out this way. ML-KEM-768 is supported too; " + many(by["ML-KEM-768"]?.used.reduce((s, u) => s + u.n, 0) || 0, "key") + " here use it.", [["Content", "AES-256-GCM", "AES-GCM"], ["One-time key wrapped with", "AES-256-GCM", "AES-GCM"], ["Key made by", "HKDF-SHA-256", "HKDF"], ["from a secret only they can open", kem, kem]]), sourceLine(c));
}
function sourceLine(c) { const p = el("div", null, "source"), a = el("span"), b = el("span"), x = el("span"); a.append(el("b", "Inventory"), c.own ? " ECDAT's scan of this program" : " file given by the administrator"); b.append(el("b", "Made"), " " + (c.made ? new Date(c.made).toLocaleString() : "unknown")); x.append(el("b", "End dates"), " " + c.source); p.append(a, b, x, button("Save the CBOM", async () => save("leaktrace-cbom.json", JSON.stringify(await api("/forensics/cbom"), null, 2), "application/json"), "save")); return p; }
function algorithmTable(box, c) {
  if (!$("afilters")) { const f = el("div"), t = el("div", null, "scroll stack"); f.id = "afilters"; t.id = "algtable"; box.replaceChildren(f, t, sourceLine(c)); }
  const paint = () => {
    const q = route.q, as = c.algorithms.filter(a => (!q.q || (a.name + " " + a.primitive + " " + a.built_on.join(" ") + " " + a.places.map(p => p[0]).join(" ")).toLowerCase().includes(q.q.toLowerCase())) && (!q.family || a.family === q.family) && (!q.file || a.places.some(p => p[0] === q.file)) && (!q.use || (q.use === "yes") === a.used.length > 0));
    table($("algtable"), ["Algorithm", "Kind", "At work here", "NIST", "Trusted here until", "Built on", "Receipts resting on it"], as.map(a => [about("alg:" + a.name, a.name, "plain mono"), FAMILY[a.family] || a.family, a.used.length ? a.used[0].n.toLocaleString() + " " + a.used[0].what + (a.used.length > 1 ? ", and " + many(a.used.length - 1, "other use") : "") : "no", nistPill(a.nist), a.trusted_until || "no date set", words_(a.built_on), a.evidence || ""]), "No algorithm fits these filters.", "crypto"); found($("afilters"), many(as.length, "algorithm"));
  };
  filters($("afilters"), [["q", "Search", "search"], ["family", "Kind", [...new Set(c.algorithms.map(a => a.family))].map(f => [f, FAMILY[f] || f])], ["file", "Component", c.components.map(x => [x.name, x.name])], ["use", "At work here", [["yes", "Yes"], ["no", "No"]]]], paint); paint();
}
async function dependencyMap(box, c, by) {
  let m = $("depmap"); if (!m) { m = el("div", null, "canvas"); m.id = "depmap"; box.replaceChildren(el("p", "From left to right: what is protected here, the algorithm that does it, and the building blocks inside that algorithm. If a building block falls, everything to its left is affected.", "soft"), m, sourceLine(c)); }
  const nodes = {}, edges = [], inner = new Set(c.algorithms.flatMap(a => a.built_on));
  for (const a of c.algorithms) if (a.used.length || inner.has(a.name) && c.algorithms.some(b => b.used.length && b.built_on.includes(a.name))) nodes["alg:" + a.name] = {id: "alg:" + a.name, ref: "alg:" + a.name, label: a.name, type: a.used.length ? "algorithm" : "inner", state: a.nist.status === "ends" ? "ends" : "", sort: a.family + a.name};
  for (const a of c.algorithms) { for (const u of a.used) { nodes["use:" + u.what] = {id: "use:" + u.what, ref: "alg:" + a.name, label: u.what[0].toUpperCase() + u.what.slice(1), type: "use"}; edges.push({id: u.what + a.name, source: "use:" + u.what, target: "alg:" + a.name, label: u.n + " times", state: ""}); } if (nodes["alg:" + a.name]) for (const b of a.built_on) if (nodes["alg:" + b]) edges.push({id: a.name + ">" + b, source: "alg:" + a.name, target: "alg:" + b, label: "is built on", state: ""}); }
  if (!Object.keys(nodes).length) { m.replaceWith(nothing("Nothing is protected on this server yet.", "crypto")); return; }
  for (const e of edges) if (nodes[e.source].type === nodes[e.target].type) e.same = 1;
  await plot(m, [...Object.values(nodes), ...edges].map(data => ({data})), lanes({use: 0, algorithm: 1, inner: 2}, [0, .5, 1], 52, 300), n => inspect(n.ref)); if (route.id?.startsWith("alg:")) m.light(route.id);
}
function components(box, c) {
  const t = el("table", null, "matrix"), h = t.createTHead().insertRow(), b = t.createTBody(), algs = c.algorithms.filter(a => a.places.length); h.append(el("th"), ...algs.map(a => { const th = el("th"); th.scope = "col"; th.append(about("alg:" + a.name, a.name)); return th; }));
  for (const f of c.components) { const tr = b.insertRow(), th = el("th"); th.scope = "row"; th.append(about("file:" + f.name, f.name, "plain mono")); tr.append(th); for (const a of algs) { const td = tr.insertCell(), n = a.places.filter(p => p[0] === f.name).length; if (n) { const x = about("file:" + f.name, null, ""); x.append(el("i")); x.title = x.ariaLabel = a.name + " in " + f.name + ", " + many(n, "place"); td.append(x); } } }
  const s = el("div", null, "scroll"); s.append(t); box.replaceChildren(el("p", "Which part of the program calls which algorithm, as ECDAT found it in the source. A dot means the call is there, not that it has run.", "soft"), s, sourceLine(c)); enter([...b.rows].slice(0, 20), 4, 14);
}
function lifecycle(box, c, by) {
  const now = new Date().getFullYear(), y0 = now - 1, y1 = Math.max(2041, ...c.algorithms.filter(a => a.trusted_until).map(a => +a.trusted_until.slice(0, 4) + 1)), x = y => Math.max(0, Math.min(100, (y - y0) / (y1 - y0) * 100)), when_ = d => { const t = new Date(d); return t.getFullYear() + (t.getMonth() + t.getDate() / 31) / 12; }, today = when_(Date.now());
  const life = el("div", null, "life"), years = el("div", null, "years"), yt = el("div", null, "track"); for (let y = y0 + 1; y <= y1; y += y1 - y0 > 24 ? 5 : 2) { const s = el("span", y, "mono"); s.style.left = x(y) + "%"; yt.append(s); } years.append(el("span", "Year", "mute"), yt); life.append(years);
  const renewed = c.history.filter(e => e.kind === "evidence.renewed");
  for (const a of c.algorithms.filter(a => a.used.length || a.nist.status === "ends" || a.evidence)) {
    const r = el("div"), t = el("div", null, "track"), bar = (from, end, cls) => { const i = el("i", null, cls); i.style.left = x(from) + "%"; i.style.width = x(end) - x(from) + "%"; t.append(i); return i; }, n = a.nist, note = (at, text) => { const s = el("span", text); s.style.left = `calc(${x(at)}% + 10px)`; s.style.top = "24%"; t.append(s); };
    for (let y = y0 + 1; y <= y1; y += y1 - y0 > 24 ? 5 : 2) { const u = el("u"); u.style.left = x(y) + "%"; t.append(u); } const line = el("u", null, "now"); line.style.left = x(today) + "%"; t.append(line);
    if (n.status === "ends") { const d = n.deprecated_after == null ? n.disallowed_after + 1 : n.deprecated_after ? n.deprecated_after + 1 : y0; if (d > y0) bar(y0, d, ""); bar(d, n.disallowed_after + 1, "old").title = "Deprecated"; bar(n.disallowed_after + 1, y1, "over").title = "Disallowed"; } else bar(y0, y1, n.status === "no end date" ? "open" : "none");
    if (a.trusted_until) { const m = about("alg:" + a.name, null, "mark day"); m.style.left = x(when_(a.trusted_until)) + "%"; m.title = m.ariaLabel = a.name + ": trusted here until " + a.trusted_until; t.append(m); }
    if (a.used.some(u => u.what === "evidence renewals")) for (const e of renewed) { const m = about("entry:" + e.id, null, "mark"); m.style.left = x(when_(e.at * 1000)) + "%"; m.title = m.ariaLabel = "Evidence renewed on " + when(e.at) + ", entry " + e.id; t.append(m); }
    r.append(about("alg:" + a.name, a.name, "plain mono"), t); life.append(r);
  }
  const key = el("div", null, "key swatches"); key.append(...[["No end date from NIST", "i", ""], ["Deprecated by NIST", "i", "old"], ["No longer allowed by NIST", "i", "over"], ["Not in NIST's report", "i", "none"], ["Today", "u", "now"], ["Trusted here until", "b", "mark day"], ["Evidence renewed", "b", "mark"]].map(([t, tag, cls]) => { const s = el("span"), w = el("span", null, "track"); w.append(el(tag, null, cls)); s.append(w, t); return s; }));
  const hist = el("ul", null, "near"); hist.append(...c.history.slice(0, 20).map(e => { const li = el("li"); li.append(about("entry:" + e.id, word(e.kind)), el("time", when(e.at))); return li; }));
  box.replaceChildren(el("p", "Solid lines are what NIST IR 8547 allows for US federal use. A dotted line means the algorithm is not in that report. NIST's dates say when use must end, not when an algorithm is broken.", "soft"), life, key, el("h3", "History of keys, dates and renewals"), hist.childElementCount ? hist : nothing("No key, date or renewal is on record yet.", "historical"), sourceLine(c)); move([...life.querySelectorAll(".track>i")], {scaleX: {from: 0}, duration: 620, ease: soft, delay: still() ? 0 : A.stagger(24)});
}
function keyTable(box, c) {
  const t = el("div", null, "scroll stack"); box.replaceChildren(el("p", "A key is named by the hash of its public half. Private keys never leave the key folder or the person's own computer and are not shown anywhere.", "soft"), t); t.id = "keytable";
  table(t, ["What it does", "Algorithm", "Held by", "Key ID", "At work since", "Record"], c.keys.map(k => [k.what, about("alg:" + k.algorithm, k.algorithm, "plain mono"), k.holder, k.key_id ? about("key:" + k.key_id, k.key_id.slice(0, 16) + "…", "plain mono") : "secret key, no public half", k.since ? stamp(k.since) : "not used yet", k.record != null ? about("entry:" + k.record, "Entry " + k.record) : ""]), "No keys.", "crypto");
  t.after(el("p", "This version does not rotate keys by itself. A person's new key is a new enrolment, and old receipts keep verifying with the old one.", "soft"));
}

// ---- D. audit ----
let rows = 100;
async function openAudit() {
  const tab = route.q.tab || "records"; if (tab === "records") await auditRecords(); else await fill($("abody_" + tab), async () => { const a = await fetched("audit", "audit"); (tab === "chain" ? auditChain : auditChecks)($("abody_" + tab), a); });
}
async function auditRecords() {
  await fill($("abody_records"), async () => {
    const newest = await theRecords(), r = await recordsOf(newest), es = inOrder(r), spec = [["q", "Search", "search"], ["cat", "Event type", Object.entries(CATEGORIES)], ["doc", "Document", docOptions(newest)], ["state", "Integrity", STATEOPT], ["from", "From", "date"], ["to", "To", "date"]];
    const paint = () => {
      const hit = es.filter(e => fits(e, route.q)).reverse(), t = el("div", null, "scroll stack"); t.id = "atable";
      const lost = r.missing.map(i => { const p = statePill("failed"); return {id: i, row: ["Entry " + i, "", "", "Missing", "", "", p]}; });
      table(t, ["Record", "Time", "Category", "Operation", "By", "Concerns", "Integrity"], [...(route.q.q ? [] : lost.map(l => l.row)), ...hit.slice(0, rows).map(e => [about(e.ref, (e.source === "heads" ? "Head " : "Entry ") + e.id, "plain mono"), stamp(e.at), CATEGORIES[e.category], word(e.kind), actor(e), [e.doc_id, subject(e)].filter(Boolean).join(", "), statePill(e.state)])], noneFits(r, es.length, "record"), "audit");
      const foot = el("div", null, "row"); if (hit.length > rows) foot.append(button("Show " + Math.min(100, hit.length - rows) + " more", async () => { rows += 100; paint(); }, "down")); else if (r.start > 0) foot.append(button("Load older records", async () => { await older(r); await auditRecords(); }, "historical"));
      foot.append(button("Save as CSV", async () => exportCsv(hit, r), "save"), button("Save as JSON", async () => exportJson(hit, r), "save")); found($("afilter"), many(hit.length, "record") + (r.start ? " of the newest " : " of ") + es.length.toLocaleString());
      $("abody_records").replaceChildren(stateBar(tally(r.records)), el("p", MEANING, "soft"), provenance(r), t, foot); if (r.missing.length) $("abody_records").prepend(alarm("Missing from the log: " + gap(r.missing) + ". Nothing after the first gap can be confirmed by a signed head."));
    };
    filters($("afilter"), spec, () => { rows = 100; if (newest.start) run(auditRecords); else paint(); }); paint();
  });
}
const SCREEN = "The page carries a code that only this server can make, and the code belongs to this view. Whoever has seen that page can copy its code onto another picture, so ask before you conclude anything.";
const HINT = "This text is no copy of the document. Some uncommon words, or names and numbers, stand near each other in both. That happens when a text is rewritten or translated, and also when two people write about the same thing. Read both before you do anything.";
const REPORT = "Each state is the result of a check made when this report was saved. A record in this report is not proof by itself: verify the log and its witnesses.";
/* a saved list says which entries of a long log it was made from */
const partOf = r => r.start ? "-entries-" + r.start + "-to-" + (r.size - 1) : "";
function exportJson(es, r) { save("leaktrace-audit-" + iso(Date.now() / 1000) + partOf(r) + ".json", JSON.stringify({made: new Date().toISOString(), note: REPORT, searched: {first_entry: r.start, last_entry: r.size - 1}, log: {entries: r.size, covered_by_witnesses: r.covered, witnesses_needed: r.k, missing: r.missing}, filters: route.q, records: es.map(e => ({record: e.ref, time: new Date(e.at * 1000).toISOString(), category: e.category, operation: e.kind, by: actor(e), concerns: subject(e) || null, document: e.doc_id || null, detail: e.detail || {root: e.root, witnesses: e.witnesses}, integrity: e.state, reason: e.why}))}, null, 2), "application/json"); }
function exportCsv(es, r) {
  const cell = v => { v = String(v ?? ""); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };      // a spreadsheet must not run a cell as a formula
  const lines = [["Record", "Time (UTC)", "Category", "Operation", "By", "Concerns", "Document", "What", "Integrity", "Reason"], ...es.map(e => [e.ref, new Date(e.at * 1000).toISOString(), CATEGORIES[e.category], word(e.kind), actor(e), subject(e), e.doc_id, says(e), STATES[e.state][0], e.why])]; save("leaktrace-audit-" + iso(Date.now() / 1000) + partOf(r) + ".csv", "\ufeff" + lines.map(l => l.map(cell).join(",")).join("\r\n"), "text/csv");
}
function auditChain(box, a) {
  const ol = el("ol", null, "chain"), heads = a.heads;
  ol.append(...heads.map((h, i) => { const li = el("li"), b = about("head:" + h.id, null, ""); if (i) { const j = el("span", null, "join" + (h.follows ? "" : " broken")), text = h.follows ? "Checked: this head only adds entries to the one before it" : "This head does not follow from the one before it: entries were changed or removed"; j.title = text; j.append(icon(h.follows ? "link" : "failed"), el("span", "+" + (h.id - heads[i - 1].id))); j.setAttribute("aria-label", text); li.append(j); } b.append(el("b", many(h.id, "entry", "entries")), el("span", when(h.at), "mute mono"), statePill(h.state), el("span", h.witnesses.length ? many(h.witnesses.length, "witness", "witnesses") : "no witness", "mute")); li.append(b); return li; }));
  const out = el("dl"); showOutside(out, a.outside);
  box.replaceChildren(el("p", "The server signs the log from time to time. Each signature covers every entry before it, and a proof between two heads shows that nothing was changed or removed in between.", "soft"), heads.length ? ol : nothing("No log head has been signed yet.", "log"), ...(a.earlier ? [el("p", many(a.earlier, "earlier head") + " not shown. The check of the whole log covers them.", "mute")] : []), el("h3", "Proof outside this server"), el("p", "Another company's store keeps a hash of the log. If somebody rewrites the log here, it no longer fits.", "soft"), out, row(to("/3d", "See the log in 3D", "button quiet")));
  if (kind !== "admin") box.lastChild.remove(); ol.scrollLeft = 1e6; enter([...ol.children].slice(-10), 8, 30);
}
function auditChecks(box, a) {
  const t = el("div", null, "scroll stack"), res = el("div"), go_ = el("button", "Check the whole log"); go_.type = "button"; go_.prepend(icon("verification")); res.setAttribute("aria-live", "polite");
  go_.onclick = () => run(async () => { const c = await api("/forensics/check", {}); drop(); showResult(res, c); const n = await fetched("audit", "audit"); past(t, n); await theRecords(); }, go_);
  box.replaceChildren(el("p", "This compares every stored record with its log entry, every signed root with the log, and every signature. The result is written to the log with the name of who asked for it.", "soft"), row(go_), res, el("h3", "Earlier checks"), t); past(t, a);
}
const past = (t, a) => table(t, ["Entry", "Time", "Asked by", "Result", "Records", "Verified", "Pending", "Failed", "Historical"], a.history.map(h => [about("entry:" + h.id, "Entry " + h.id, "plain mono"), stamp(h.at), h.by, h.ok ? pill("Everything fits", "good") : pill("Problems found", "wrong"), h.records, h.verified, h.pending, h.failed, h.historical]), "The whole log has not been checked yet.", "verification");
function showResult(box, c) {
  const ul = el("ul", null, "results"), h = el("h3", c.ok ? "Everything fits" : "Problems found"); ul.append(...c.results.map(r => { const li = el("li", null, r.ok ? "" : "no"); li.append(icon(r.ok ? "verified" : "failed"), el("span", r.check), el("span", r.why, "soft")); return li; })); if (!c.ok) h.className = "bad";
  box.replaceChildren(h, ul, stateBar(c.counts), ...(c.failed.length ? [near(c.failed.map(f => ({id: f.id, text: f.why, state: "failed"})))] : [])); [...ul.children].forEach((li, i) => { move(li, {opacity: {from: 0}, y: {from: 6}, delay: i * 90, duration: 280, ease: soft}); draw(li.querySelectorAll("path"), {delay: i * 90 + 80, duration: 320}); });
}
function showOutside(dl, outside) {
  list(dl, outside.length ? outside.flatMap(o => [[o.store, !o.fits ? pill("Holds other heads: this log was changed or rolled back", "wrong") : o.pins ? pill("Holds the same signed heads", "good") : pill("Nothing held yet", "wait")], ...(o.pins ? [["Held", o.pins + (o.pins === 1 ? " time" : " times") + ", first " + when(o.first) + ", last " + when(o.last)]] : []), ...(o.trouble ? [["Last try failed", o.trouble]] : [])]) : [["State", "not set up (services.txt in the LeakTrace folder)"]]);
}

// ---- evidence register ----
async function openEvidence() {
  if (route.q.tab === "web") return openWeb();
  if (route.q.tab === "requests") return openGateDesk();
  if (route.q.tab === "personal") return openPersonal();
  if (route.q.tab === "report") return openLinks();
  if ((route.q.tab || "register") !== "register") return;
  await fill($("ebody"), async () => {
    const docs = await fetched("documents", "documents"), paint = () => {
      const q = (route.q.q || "").toLowerCase(), hit = docs.filter(d => (!q || (d.doc_id + " " + d.title + " " + d.fingerprint + " " + d.shared.map(s => s.name).join(" ")).toLowerCase().includes(q)) && (!route.q.found || (route.q.found === "yes") === d.findings > 0)), t = el("div", null, "scroll stack"); t.id = "regtable";
      table(t, ["Document", "Title", "Fingerprint", "Lifecycle", "Copies", "Findings", "Registered"], hit.map(d => [about("doc:" + d.doc_id, d.doc_id, "plain mono"), d.title, d.marks ? short(d.fingerprint) : pill("None: too little text", "wait"), stages(d), d.releases, d.findings ? pill(String(d.findings), "lead", "finding") : "0", stamp(d.at)]), docs.length ? "No document fits these filters." : "No document is registered yet.", "document");
      found($("efilters"), many(hit.length, "document")); $("ebody").replaceChildren(t);
    }; filters($("efilters"), [["q", "Search", "search"], ["found", "With findings", [["yes", "Yes"], ["no", "No"]]]], paint); paint();
  });
}
function sharedWith(all_) { if (!all_.length) return "nobody"; const box = el("div", null, "lines"); box.append(...all_.map(s => { const r = el("span", null, "row"); r.append(el("span", WITH[s.kind] + " " + s.name), s.look_only ? pill("Look only", "", "eye") : "", s.ended ? pill("Ended " + brief(s.ends), "", "historical") : el("span", until(s.ends), "soft")); return r; })); return box; }
function stages(d) { const ol = el("ol", null, "stages"), s = (text, did, cls = "") => { const li = el("li", null, (did ? "did " : "") + cls); li.append(icon(did ? "check" : "alone"), text); return li; }; ol.append(s("Registered", true), s("Fingerprinted", d.marks > 0), s("Released", d.releases > 0), ...(d.findings ? [s("Found again", true, "lead")] : [])); return ol; }

// ---- overview ----
async function openOverview() {
  const view_ = $("obody"); await fill(view_, async () => {
    const [r, docs, c] = await Promise.all([theRecords(), fetched("documents", "documents"), fetched("crypto", "crypto")]), es = r.records, cr = await recordsOf(r, {cases: 1}), cases = cr.records.filter(e => e.case), n = s => cases.filter(e => e.case === s).length, rel = es.filter(e => e.kind === "document.released"), signed = rel.filter(e => e.detail.signed_by_person).length, last = es.filter(e => e.kind === "audit.checked").at(-1), printed = docs.filter(d => d.marks).length;
    const card = (title, href, text, ...x) => { const s = el("section", null, "card"), h = el("div", null, "head"); h.append(el("h2", title), to(href, text)); s.append(h, ...x); return s; }, line = pairs => { const dl = el("dl"); list(dl, pairs); return dl; };
    const wide = card("Integrity of the record", link("audit"), "Audit workspace", stateBar(tally(es), "audit"), el("p", MEANING, "soft"), band(inOrder(r)), provenance(r)); wide.classList.add("wide"); if (r.missing.length) wide.prepend(alarm("Missing from the log: " + gap(r.missing) + "."));
    const recent = el("ul", null, "near"); recent.append(...inOrder(r).slice(-8).reverse().map(e => { const li = el("li"); li.append(about(e.ref, word(e.kind)), ...(e.doc_id ? [el("code", e.doc_id)] : []), el("time", when(e.at))); return li; }));
    const open = el("ul", null, "near"); open.append(...cases.filter(e => e.case !== "closed").slice(-5).reverse().map(e => { const li = el("li"); li.append(about("entry:" + e.id, word(e.kind)), ...(e.doc_id ? [el("code", e.doc_id)] : []), el("time", when(e.at))); return li; }));
    const asym = c.keys.filter(k => c.algorithms.find(a => a.name === k.algorithm && ["post-quantum", "public key, before post-quantum"].includes(a.family))), pq = asym.filter(k => c.algorithms.find(a => a.name === k.algorithm).family === "post-quantum");
    view_.replaceChildren(wide, card("Investigations", link("investigations"), "All investigations", line([["Open", n("open") + newestOnly(cr)], ["Being looked into", n("investigating") + newestOnly(cr)], ["Closed", n("closed") + newestOnly(cr)]]), open.childElementCount ? open : el("p", "Nothing waits to be looked into.", "soft")),
      card("Documents and attribution", link("evidence"), "Evidence register", line([["Registered", docs.length], ["With a fingerprint", printed + " of " + docs.length], ["Copies handed over", rel.length + newestOnly(r)], ["Signed for by the person", signed + " of " + rel.length], ["Findings", docs.reduce((s, d) => s + d.findings, 0)]])),
      card("Protection and renewal", link("crypto"), "Cryptographic inventory", line([["Stored encrypted", docs.filter(d => d.stored).length + " of " + docs.length + " documents"], ["Post-quantum keys", pq.length + " of " + asym.length], ["Receipts renewed", c.renewal.renewed + " of " + c.renewal.receipts], ["Past their date", c.renewal.configured ? c.renewal.lapsed ? pill(String(c.renewal.lapsed), "wrong") : "none" : "no dates set"], ["Last check of the whole log", last ? about("entry:" + last.id, when(last.at)) : "never"]])),
      card("Latest events", link("timeline"), "Evidence timeline", recent.childElementCount ? recent : nothing("Nothing is on record yet.", "timeline"))); enter([...view_.children], 8, 50);
  });
}

// ---- the details panel: one thing, all its checks, and the way to everything connected with it ----
const part = (title, ...x) => { const s = el("section"); s.append(el("h3", title), ...x); return s; };
function near(items) { const ul = el("ul", null, "near"); ul.append(...items.filter(e => e.kind !== "release.person").map(e => { const li = el("li"); li.append(about("entry:" + e.id, e.kind ? word(e.kind) : "Entry " + e.id), ...(e.doc_id ? [el("code", e.doc_id)] : []), ...(e.text ? [el("span", e.text, "soft")] : []), ...(e.at ? [el("time", when(e.at))] : []), ...(e.state && STATES[e.state] ? [statePill(e.state)] : [])); return li; })); return ul; }
const checks = cs => { const ul = el("ul", null, "results"); ul.append(...cs.map(c => { const li = el("li", null, c.ok ? "" : "no"); li.append(icon(c.ok ? "verified" : "failed"), el("span", c.check + (c.ok ? "" : ": no")), ...(c.why ? [el("span", c.why, "soft")] : [])); return li; })); return ul; };
const ways = (...x) => { const d = row(...x.filter(Boolean).map(([href, text]) => to(href, text, "button quiet"))); return part("Look further", d); };
function panel(type, title, state, parts) {
  const p = $("inspector"), was = p.hidden, top = el("div", null, "bar-top"), x = el("button", null, "icon"), h = el("h2", title); x.type = "button"; x.ariaLabel = "Close details"; x.append(icon("close")); x.onclick = () => shut(); h.tabIndex = -1; top.append(el("span", type, "mute"), x);
  p.replaceChildren(top, h, ...(state ? [state] : []), ...parts.filter(Boolean)); p.hidden = false; $("app").classList.add("beside"); p.scrollTop = 0; if (was) move(p, innerWidth > 760 ? {x: {from: 40}, opacity: {from: 0}, duration: 320, ease: soft} : {y: {from: 60}, opacity: {from: 0}, duration: 320, ease: soft}); else enter([...p.children].slice(1), 5, 18); return h;
}
let cameFrom = null;
function inspect(ref) { cameFrom = document.activeElement; const h = link(route.view, ref, route.q); if (location.hash === h) return details(ref, true); history.pushState(null, "", h); route.id = ref; details(ref, true); }
function shut(quiet) { const p = $("inspector"); if (p.hidden) return; p.hidden = true; $("app").classList.remove("beside"); $("canvas")?.light?.(null); if (quiet) return; route.id = ""; history.replaceState(null, "", link(route.view, "", route.q)); if (cameFrom?.isConnected) cameFrom.focus({preventScroll: true}); }
async function details(ref, focus) {
  const [type, ...x] = ref.split(":"), id = x.join(":"), turn = details.turn = {}, show = (...a) => { if (details.turn !== turn) return; const h = panel(...a); if (focus) h.focus({preventScroll: true}); };
  if ($("inspector").hidden) show("Loading", "One moment", null, [waiting(5)]);
  try {
    if (type === "entry") {
      const r = await api("/forensics/records/" + id), dl = el("dl"), who = r.account_id && r.name; list(dl, [["Recorded", stamp(r.at)], ["Source", el("code", "log entry " + r.id)], ["Kind", el("code", r.kind)], ["Category", CATEGORIES[r.category]], ["By", actor({...r, detail: r.detail})], ...(who && subject(r) ? [["Concerns", about("person:" + r.account_id, r.name)]] : []), ...(r.doc_id ? [["Document", about("doc:" + r.doc_id, r.doc_id, "plain mono")]] : []), ["Leaf hash", short(r.leaf)], ...fields(r.detail)]);
      const rec = r.receipt, share = r.detail.containment, bar = share != null ? el("div", null, "share") : null; if (bar) { const i = el("i"); i.style.setProperty("--v", share); bar.append(i, el("span", Math.round(share * 100) + "%", "num")); }
      show(CATEGORIES[r.category], word(r.kind), statePill(r.state), [el("p", r.why, "soft"), r.kind === "hint.reworded" ? el("p", HINT, "soft") : r.kind === "finding.screen" ? el("p", SCREEN, "soft") : r.kind === "personal.fits" ? el("p", "Verified means that this record is unchanged in the log. The method behind it is an experiment that nobody has reviewed. The copy given to this person was used; who passed it on is not shown.", "soft") : r.kind === "personal.together" ? el("p", "Verified means that this record is unchanged in the log. The copies of " + r.detail.people + " people fit the found one when they are mixed. At least one of them was used. Whether this person\u2019s was depends on the rule of the document: the page Personal copies says which one it has. The comparison was made by the witness, whose signed answer is kept. The method is an experiment that nobody has reviewed.", "soft") : null, part("Record", dl), bar && part("Share of the fingerprint found again", bar, el("p", "A finding is evidence to weigh. It does not say who passed the copy on.", "soft")), part("Checks made just now", checks(r.checks)), r.protection.length ? part("Protected by", ...protects(r.protection)) : null, r.renewals.length ? part("Renewed", near(r.renewals.map(n => ({id: r.id, text: "with " + n.algorithm + " over " + n.hash, at: n.at})))) : null,
        r.notes.length ? part("Case notes", ...r.notes.map(n => el("p", when(n.at) + ", " + n.status + (n.note ? ": " + n.note : "")))) : null, r.related.length ? part("Belongs to", near(r.related.slice(0, 20).map(i => ({id: i})))) : null, r.near.length ? part("Connected records", near(r.near)) : null, ways([link("timeline", ref, {doc: r.doc_id, person: r.doc_id ? "" : r.account_id}), "Timeline"], (r.doc_id || r.account_id) && [link("graph", ref, r.doc_id ? {doc: r.doc_id} : {person: r.account_id}), "Graph"], [link("audit", ref), "Audit"], r.case !== undefined || /^finding|denied|blocked/.test(r.kind) ? [link("investigations", ref), "Investigation"] : null),
        (r.kind === "finding.public" || (r.kind === "hint.reworded" && !("reported_by" in r.detail))) && r.state !== "historical" ? row(button("Save the copy", () => webCopy(r.id), "save")) : null,
        r.state !== "historical" && /^(finding|hint|personal)\./.test(r.kind) && !/^personal\.(rule|package|asked|compared|look)$/.test(r.kind) ? packaging({finding: r.id}, r.kind === "finding.public") : null,
        rec ? row(button("Save receipt", async () => save("receipt-" + rec.log_index + ".json", JSON.stringify(rec, null, 2), "application/json"), "save")) : null]);
    } else if (type === "head") {
      const h = (await theRecords()).heads.find(h => h.id === +id) || (await fetched("audit", "audit")).heads.find(h => h.id === +id); if (!h) throw new Error("this head is not among the newest ones"); const dl = el("dl"); list(dl, [["Signed", stamp(h.at)], ["Covers", "entries 0 to " + (h.id - 1)], ["Root", el("code", h.root)], ["Algorithm", about("alg:" + h.algorithm.toUpperCase(), h.algorithm.toUpperCase(), "plain mono")], ["Signed with", about("key:" + h.key_id, h.key_id.slice(0, 16) + "…", "plain mono")], ["Witnesses", h.witnesses.join(", ") || "none"]]);
      show("Verification", "Log head over " + many(h.id, "entry", "entries"), statePill(h.state), [el("p", h.why, "soft"), part("Head", dl), part("Checks made just now", checks([{check: "The server's signature verifies", ok: h.signed}, {check: "This log still gives the root that was signed", ok: h.fits}, {check: "Enough witnesses signed it", ok: h.state === "verified"}])), ways([link("audit", ref, {tab: "chain"}), "Signed heads"], [link("timeline", ref), "Timeline"])]);
    } else if (type === "doc") {
      const [docs, r] = await Promise.all([fetched("documents", "documents"), theRecords().then(r => recordsOf(r, {doc: id}))]), d = docs.find(d => d.doc_id === id); if (!d) throw new Error("no document with this ID"); const dl = el("dl"), es = r.records.filter(e => e.doc_id === id), finds = es.filter(e => /^finding\.(device|public|reported)$/.test(e.kind)); list(dl, [["ID", el("code", d.doc_id)], ["Registered", stamp(d.at)], ["May be opened by", sharedWith(d.shared)], ["Stored", d.stored ? sealed() : "not on this server"], ["Copies", d.releases], ["Findings", d.findings]]);
      const fp = el("dl"); list(fp, d.marks ? [["Hash of it", el("code", d.fingerprint)], ["Marks", d.marks.toLocaleString() + " parts of the text"]] : [["State", "none: the file has too little text, so copies cannot be recognised"]]);
      const compare = finds.slice(-8).reverse().map(e => { const s = el("div", null, "share"), i = el("i"); i.style.setProperty("--v", e.detail.containment); s.append(i, el("span", Math.round(e.detail.containment * 100) + "%", "num")); const w = el("div"); w.append(about("entry:" + e.id, word(e.kind)), " ", el("time", when(e.at), "mute"), s); return w; });
      show("Document", d.title, stages(d), [part("Identity", dl), part("Fingerprint", fp), compare.length ? part("Copies found again, compared with the fingerprint", ...compare) : null, part("Watermark", d.personal ? el("p", "Given out as personal copies (experimental): the wording differs from person to person. See Evidence Management, Personal copies.", "soft") : el("p", "This version puts no watermark into released files. A test-only mark in plain text files exists for trying the flow and is never evidence.", "soft")), es.length ? part("On record", near(es.slice(-12).reverse())) : null, ways([link("timeline", ref, {doc: id}), "Timeline"], [link("graph", ref, {doc: id}), "Graph"], [link("audit", ref, {doc: id}), "Audit"]), packaging({doc: id})]);
    } else if (type === "person") {
      const r = await recordsOf(await theRecords(), {person: id}), es = r.records.filter(e => e.account_id === +id), name = es.find(e => e.name)?.name || "Account " + id, got = es.filter(e => e.kind === "document.released"), finds = es.filter(e => e.category === "attribution"), docs = [...new Set(got.map(e => e.doc_id))], dl = el("dl"); list(dl, [["Copies received", got.length + newestOnly(r)], ["Signed for", got.filter(e => e.detail.signed_by_person).length + newestOnly(r)], ["Findings that name them", finds.length + newestOnly(r)]]);
      show("Recipient", name, null, [finds.length ? el("p", "A finding on somebody's device is evidence to weigh, not proof that they leaked a file.", "soft") : null, part("On record", dl), docs.length ? part("Documents received", ...docs.map(d => { const w = el("div", null, "row"); w.append(about("doc:" + d, d, "plain mono"), el("span", many(got.filter(e => e.doc_id === d).length, "copy", "copies"), "mute")); return w; })) : null, finds.length ? part("Findings", near(finds.slice(-8).reverse())) : null, part("Newest records", near(es.slice(-10).reverse())), ways([link("timeline", ref, {person: id}), "Timeline"], [link("graph", ref, {person: id}), "Graph"])]);
    } else if (type === "alg") {
      const c = await fetched("crypto", "crypto"), a = c.algorithms.find(a => a.name === id); if (!a) throw new Error("this algorithm is not in the inventory"); const dl = el("dl"), src = to(c.url, c.source); src.target = "_blank"; src.rel = "noopener"; list(dl, [["Kind", FAMILY[a.family] || a.family], ...(a.primitive ? [["Primitive", PRIMITIVE[a.primitive] || a.primitive]] : []), ...(a.parameter ? [["Parameter set", a.parameter]] : []), ["NIST", a.nist.words], ["Read in", src], ["Trusted here until", a.trusted_until || "no date set"], ...(a.name === "AES-GCM" ? [["Key length", "256 bits, always"]] : [])]);
      const chips = ns => { const d = el("div", null, "row"); d.append(...ns.map(n => about("alg:" + n, n, "plain mono"))); return d; }, files = {}; a.places.forEach(([f, l]) => (files[f] ??= []).push(l)); const fl = el("dl"); list(fl, Object.entries(files).map(([f, l]) => [about("file:" + f, f, "plain mono"), "line " + plainly(l.filter(Boolean))])); fl.style.gridTemplateColumns = "minmax(0,1fr) minmax(0,1fr)";
      const u = el("dl"); list(u, a.used.map(x => [x.n.toLocaleString(), x.what])); u.style.gridTemplateColumns = "minmax(48px,auto) minmax(0,1fr)";
      show("Algorithm", a.name, nistPill(a.nist), [part("Status", dl, el("p", a.nist.status === "not in the report" ? "The report does not name it. That says nothing about its strength." : "NIST's dates say when US federal use must end. They do not say when an algorithm is broken.", "soft")), part("What it protects here", a.used.length ? u : el("p", "Nothing on this server now. The code supports it.", "soft")), a.built_on.length ? part("Built on", chips(a.built_on)) : null, a.inside.length ? part("Part of", chips(a.inside)) : null, a.places.length ? part("In the source", fl) : null, a.records.length ? part("Receipts resting on it (" + a.evidence + ")", near(a.records.slice(0, 12).map(i => ({id: i, kind: "document.released"})))) : null, ways([link("crypto", ref, {tab: "map"}), "Dependency map"], [link("crypto", ref, {tab: "lifecycle"}), "Lifecycle"])]);
    } else if (type === "file") {
      const c = await fetched("crypto", "crypto"), f = c.components.find(f => f.name === id); if (!f) throw new Error("not in the inventory"); const dl = el("dl"); list(dl, f.algorithms.map(n => [about("alg:" + n, n, "plain mono"), "line " + plainly(c.algorithms.find(a => a.name === n).places.filter(p => p[0] === id).map(p => p[1]).filter(Boolean))])); dl.style.gridTemplateColumns = "minmax(0,1fr) minmax(0,1fr)";
      show("Component", f.name, null, [f.about ? el("p", f.about, "soft") : null, part("Algorithms it calls", dl), ways([link("crypto", ref, {tab: "algorithms", file: id}), "In the table"])]);
    } else if (type === "key") {
      const c = await fetched("crypto", "crypto"), k = c.keys.find(k => k.key_id === id); if (!k) throw new Error("this key is not on record here"); const dl = el("dl"); list(dl, [["What it does", k.what], ["Held by", k.account_id ? about("person:" + k.account_id, k.holder) : k.holder], ["Algorithm", about("alg:" + k.algorithm, k.algorithm, "plain mono")], ["Key ID", el("code", k.key_id)], ["At work since", k.since ? stamp(k.since) : "not used yet"], ...(k.record != null ? [["Enrolled", about("entry:" + k.record, "Entry " + k.record)]] : [])]);
      show("Key", k.what, null, [part("Public facts", dl, el("p", "The key ID is the hash of the public half. The private half is not shown anywhere.", "soft")), ways([link("crypto", ref, {tab: "keys"}), "All keys"])]);
    } else throw new Error("unknown reference");
    if (route.view === "graph") light(ref); if (route.view === "crypto") $("depmap")?.light?.(ref);
  } catch (e) { show("Details", "This could not be shown", null, [el("p", e.message, "bad"), row(button("Try again", async () => details(ref, true), "renew"))]); }
}
function protects(ps) { return ps.map(p => { const d = el("div", null, "row"); d.append(about("alg:" + p.name, p.name, "plain mono"), el("span", {sign: "signature", hash: "hash"}[p.role] || p.role, "mute"), el("span", p.trusted_until ? "trusted here until " + p.trusted_until : "NIST: " + p.nist, "soft")); return d; }); }
addEventListener("keydown", e => { if (e.key === "Escape" && !document.querySelector("dialog[open]") && $("inspector") && !$("inspector").hidden) shut(); });

// ---- the public web: what is read, when, and where copies stand now (webwatch.py) ----
const KINDS = {site: "Whole site", page: "One page", search: "Web search"}, EVERY = {1: "Every hour", 6: "Every 6 hours", 24: "Every day", 168: "Every week"};
// ---- evidence packages: one file that somebody can check without this server (package.py, verify.py) ----
function packaging(what, copy) {
  const make = async () => {
    const yes = await ask({title: "Make an evidence package?", text: "The file holds names and records about the people who received the document. Pass it on only to somebody who may see them. Making it is written to the log.", yes: "Make package", ...(copy ? {tick: "Put the found copy into it. It comes from outside and can hold harmful content."} : {})});
    if (!yes) return;
    const got = await api("/forensics/package", {...what, copy: copy && yes.tick === true}); unpack(got);
    say("Saved " + got.filename + " with " + many(got.entries, "log entry", "log entries") + (got.left_out.length ? ". Left out: " + got.left_out.join("; ") : ""));
  };
  return part("Evidence package", el("p", "One file with the log entries, their proofs, the signatures and the renewals. Anybody with LeakTrace can check it without this server and its database: leaktrace verify --package", "soft"), row(button("Make package", make, "save")));
}
async function webCopy(entry) {
  if (!await ask({title: "Save a copy of this page?", text: "It comes from a page LeakTrace does not control and can hold harmful content. Open it only on a computer meant for that. Saving it is written to the log.", yes: "Save the copy"})) return;
  unpack(await api("/web/copies/" + entry));
}
const outside = url => { const a = to(url, url, "mono"); a.target = "_blank"; a.rel = "noopener noreferrer"; return a; };
function lastVisit(w) {
  if (w.running) return pill("Reading now", "wait", "renew");
  const r = w.result, box = el("div", null, "lines"); if (!r) return pill("Not read yet", "wait");
  const reasons = Object.entries(r.why || {}), what = [r.read && many(r.read, "page") + " read", r.not_read && r.not_read + " not read"].filter(Boolean).join(", ") || "Nothing read";
  box.append(r.read ? el("span", what) : pill(what, "wrong"), el("span", when(w.checked_at), "soft"));
  if (reasons.length) { const d = el("details"), u = el("ul"); u.append(...reasons.map(([why, n]) => el("li", why[0].toUpperCase() + why.slice(1) + (n > 1 ? " (" + many(n, "page") + ")" : "")))); d.append(el("summary", "Why"), u); box.append(d); }
  return box;
}
let webAgain = 0;
async function openWeb() {
  clearTimeout(webAgain); const mine = may("admin");
  await fill($("webbody"), async () => {
    const r = await api("/web"), box = el("div", null, "scroll stack"), at = new Map(r.watches.map(w => [w.id, w]));
    const act = (w, what, text) => async () => { await api("/web/" + w.id + "/" + what, {}); await openWeb(); say(text); };
    table(box, ["Address or words", "What", "How often", "Last visit", "Copies now", ...(mine ? [""] : [])], r.watches.map(w => {
      const n = r.found.filter(f => f.watch === w.id).length, name = el("div", null, "lines"); name.append(w.kind === "search" ? el("strong", w.address) : outside(w.address));
      if (w.kind === "site") name.append(el("span", many(w.known, "page") + " known" + (w.waiting ? ", " + w.waiting.toLocaleString() + " waiting for their turn" : ""), "soft"));
      return [name, KINDS[w.kind], (EVERY[w.hours] || "Every " + w.hours + " hours") + (w.kind === "page" ? "" : ", up to " + many(w.pages, "page")), lastVisit(w), n ? pill(String(n), "lead", "finding") : "0",
        ...(mine ? [row(button("Check now", act(w, "check", "The visit starts within a minute."), "renew"), button("Remove", async () => { if (await ask({title: "Stop reading " + w.address + "?", text: "Findings and their kept copies stay on record.", yes: "Remove", danger: true})) await act(w, "remove", "Removed.")(); }, "bin"))] : [])];
    }), mine ? "Nothing is watched yet. Add a page, a site or a search below." : "Nothing is watched yet. The administrator chooses what is read.", "search");
    const seen = el("div", null, "scroll stack"), hints = new Map(); r.found.forEach(f => f.found.forEach(x => x.reworded && hints.set(f.url + x.doc_id, [f, x])));
    if (hints.size) table(seen, ["Page", "Document", "Last seen", ""], [...hints.values()].map(([f, x]) => [outside(f.url), about("doc:" + x.doc_id, x.doc_id, "plain mono"), when(f.checked_at),
      row(about("entry:" + x.log_index, "Possible rewrite " + x.log_index, "quiet"), button("Save the copy", () => webCopy(x.log_index), "save"))]), "", "finding");
    $("webbody").replaceChildren(el("h2", "Copies on public pages"), removals(r.places, r.search), el("p", "A match is something to look into. It does not say who put the copy there.", "soft"),
      ...(hints.size ? [el("h2", "Possible rewrites"), seen] : []), el("h2", "Read regularly"), box);
    const f = $("addweb"); if (f) { const o = f.elements.kind.querySelector("[value=search]"); o.disabled = !r.search; o.textContent = r.search ? "Web search" : "Web search (needs a Firecrawl key)"; if (o.disabled && f.elements.kind.value === "search") f.elements.kind.value = "site"; f.elements.kind.onchange?.(); }
    // the administrator sees a visit end by itself; each look of the security team is on record, so theirs is not repeated
    if (mine && r.watches.some(w => w.running || !w.result)) webAgain = setTimeout(() => route.view === "evidence" && route.q.tab === "web" && kind && !document.querySelector("dialog[open]") && openWeb(), 4000);
  });
}
