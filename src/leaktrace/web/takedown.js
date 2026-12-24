/* Copies on public pages (takedown.py): how far the removal of each one is, the request to the site, and the search for more copies.
   LeakTrace writes a request; a person reads it, stands by it and sends it. */
"use strict";
const REMOVAL = {up: ["Online", "wait", "finding"], prepared: ["Request written, not sent", "wait", "pending"], sent: ["Request sent", "wait", "send"], refused: ["Site refused", "wrong", "failed"],
  withdrawn: ["Request withdrawn", "", "alone"], gone: ["No longer on the page", "good", "verified"]};
const LAWHELP = {site: "For confidential documents when no copyright form fits. The site decides by its own terms.",
  eu: "For any illegal content, on hosts that serve people in the EU. They must offer a way to send such notices.",
  us: "Only if your organisation owns the copyright. One statement is made under penalty of perjury.",
  in: "Only if your organisation owns the copyright. You promise to sue within 21 days and to show the site the court's order. Ask a lawyer first."};
let asked = {};                    // what was typed last, kept in this window only

function removalState(p) {
  const box = el("div", null, "lines"); box.append(pill(...REMOVAL[p.state]));
  const line = p.state === "gone" ? "seen gone on " + brief(p.since) : p.state === "sent" ? "to " + p.to + ", " + brief(p.since) : p.state === "up" ? "found " + brief(p.found_at) : brief(p.since);
  box.append(el("span", line, "soft"));
  if (p.checked_at && p.state !== "gone") box.append(el("span", "still there on " + brief(p.checked_at), "soft"));
  if (p.back_from != null) box.append(el("span", "came back after finding " + p.back_from, "copper"));
  return box;
}
function removals(places, search) {
  const mine = may("admin"), box = el("div", null, "scroll stack");
  table(box, ["Page", "Document", "Removal", ""], places.map(p => {
    const acts = row(), first = p.state === "up";
    if (mine && p.state === "prepared") acts.append(button("I sent it", () => markSent(p), "verified", ""));
    if (mine && p.state !== "gone") acts.append(button(first ? "Ask for removal" : "Write again", () => askRemoval(p), "send", first ? "" : "quiet"));
    if (mine && p.state === "sent") acts.append(button("Site refused", () => closeRemoval(p, "refused", "Written down."), "failed"), button("Withdraw", () => closeRemoval(p, "withdrawn", "Written down. Tell the site as well."), "bin"));
    if (mine && p.kept) acts.append(button("Find more copies", () => findMore(p, search), "search"));
    if (mine && p.kept && p.personal) acts.append(button("Whose wording?", () => whose(p), "copyof"));
    if (p.kept) acts.append(button("Save the copy", () => webCopy(p.finding), "save"));
    acts.append(about("entry:" + p.finding, "Finding " + p.finding, "quiet"));
    return [outside(p.url), about("doc:" + p.doc_id, p.doc_id, "plain mono"), removalState(p), acts];
  }), "No copy was found on a page that was read.", "verified");
  return box;
}
async function markSent(p) {
  const a = await ask({title: "Where did you send it?", text: "For the record: the address or form you used. It is written to the log.", field: "Sent to", yes: "Write it down"});
  if (!a) return; await api("/web/copies/" + p.finding + "/sent", {to: a.value}); await openWeb(); say("Written down. LeakTrace keeps reading the page and says when the copy is gone.");
}
async function closeRemoval(p, result, text) { await api("/web/copies/" + p.finding + "/closed", {result}); await openWeb(); say(text); }

function askRemoval(p) {
  const d = $("removal"), f = $("removalform"), out = $("removalout"), e = f.elements, note = $("lawhelp");
  $("removalwhere").textContent = p.url; out.replaceChildren(); out.hidden = true; f.hidden = false; f.reset();
  for (const k of ["name", "organisation", "email", "address", "work", "why"]) e[k].value = asked[k] || "";
  e.law.value = asked.law || "site";
  (e.law.onchange = () => { note.textContent = LAWHELP[e.law.value]; const post = e.law.value === "us" || e.law.value === "in"; e.address.required = post; $("postal").firstChild.textContent = "Postal address and phone" + (post ? "" : " (not needed here)"); })();
  f.onsubmit = ev => { ev.preventDefault(); run(async () => {
    asked = Object.fromEntries(["law", "name", "organisation", "email", "address", "work", "why"].map(k => [k, e[k].value]));
    const r = await api("/web/copies/" + p.finding + "/notice", {...asked, statements: e.statements.checked}), t = el("textarea", null, "code"); t.readOnly = true; t.rows = 14; t.value = r.text; t.setAttribute("aria-label", "The request");
    const bar = row(copier("Copy", r.text), button("Save the request", async () => save(r.filename, r.text, "text/plain"), "save"));
    if (r.proof) bar.append(button("Save the proof", async () => save(r.proof_name, r.proof, "application/json"), "verification"));
    out.replaceChildren(el("h3", "Read it, then send it yourself"), t, bar,
      el("p", r.proof ? "Send the proof with it. With it the site can check that text of this page was in your log before. It shows only text that is on the page already, not the rest of the document, its title or who received it." : "There is no proof for this page: " + r.no_proof + ".", "soft"),
      el("p", "Look for a report, abuse or legal page on the site. Sites may pass requests on or publish them, for example in the Lumen database, so nothing secret belongs in the text.", "soft"),
      row(button("Done", async () => { d.close(); await openWeb(); }, "verified", "")));
    f.hidden = true; out.hidden = false; out.querySelector("h3").tabIndex = -1; out.querySelector("h3").focus();
  }, ev.submitter); };
  $("removalno").onclick = () => d.close(); d.showModal(); e.law.focus();
}

async function findMore(p, search) {
  const r = await api("/web/copies/" + p.finding + "/phrases", {}), d = $("more"), list_ = el("div", null, "stacked");
  for (const words of r.phrases) {
    const q = "\"" + words + "\"", g = el("a", "Search with Google"), c = el("article", null, "ask"); g.href = "https://www.google.com/search?q=" + encodeURIComponent(q); g.target = "_blank"; g.rel = "noopener noreferrer";
    const bar = row(copier("Copy", q), g); c.append(el("p", words, "mono"), bar); list_.append(c);
    if (search) bar.append(button("Search every day", async () => { await api("/web", {kind: "search", address: q, hours: 24, pages: 20}); say("Added to the list below."); }, "renew"));
  }
  $("morebody").replaceChildren(el("p", r.phrases.length ? "These words stand on the public page already, so a search with them gives nothing new away. They come from different parts of the text, because a copy can be a piece of it." :
    "This page has no stretch of words that is plain enough for a search. Short texts, tables, and texts full of names or numbers often have none.", "soft"), list_,
    ...(r.phrases.length && !search ? [el("p", "With a Firecrawl key LeakTrace can run these searches every day by itself.", "soft")] : []));
  $("moreno").onclick = () => { d.close(); openWeb().catch(() => {}); }; d.showModal();
}
async function whose(p) {
  if (!await ask({title: "Compare the wording with each person's copy?", text: "The result can point to the copy that was used. It is a lead, never proof: a copy can be stolen, lent or left open. At most 10 different files can be compared for each document.", yes: "Compare"})) return;
  await api("/web/copies/" + p.finding + "/compare", {}); await go("evidence", "", {tab: "personal"}); say("Compared. The result is under the document.");
}
