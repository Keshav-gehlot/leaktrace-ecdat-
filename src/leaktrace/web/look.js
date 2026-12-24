/* Shared by the console and the 3D view: small helpers, icons, light and dark, and all motion (anime.js).
   Every motion starts somewhere else and ends in the page's normal state. So when a person has asked
   their system for less motion, or anime.js is missing, it is left out and nothing is lost. */
"use strict";
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };
const when = t => new Date(t * 1000).toLocaleString();
const brief = t => new Date(t * 1000).toLocaleString([], {dateStyle: "medium", timeStyle: "short"});
const stamp = t => { const e = el("time", when(t)); e.dateTime = new Date(t * 1000).toISOString(); return e; };
const WORDS = {"account.created": "Person added", "account.address": "Address changed", "account.role": "Role changed", "keys.enrolled": "Signing keys added", "key.released": "Document key released", "key.refused": "Document key refused", "key.policy": "Way of giving documents out changed", "user.token_issued": "Sign-in token made", "user.password_set": "Password set", "user.tokens_revoked": "Signed out",
  "document.registered": "Document added", "document.roles": "Roles of a document changed", "document.shared": "Document shared", "document.unshared": "Sharing stopped", "group.created": "Group made", "group.deleted": "Group deleted", "group.member": "Added to a group", "group.member_left": "Taken out of a group", "document.released": "Document handed over", "release.person": "Person written down for a copy", "device.enrolled": "Device added", "device.revoked": "Device removed", "access.denied": "Access refused",
  "finding.device": "Copy found on a device", "finding.public": "Copy found on a public page", "finding.mail": "Copy sent outside by mail", "finding.drive": "Copy in Drive open to outsiders", "drive.closed": "Drive file closed to outsiders", "account.connected": "Work account connected", "account.disconnected": "Work account disconnected", "finding.reported": "Copy handed in", "finding.screen": "Picture of a look-only page", "finding.identified": "Test mark read", "hint.reworded": "Possible rewrite, to be checked", "report.received": "Handed in a copy",
  "personal.rule": "Personal copies: rule fixed", "personal.package": "Personal copies: document prepared", "personal.asked": "Personal copy asked for", "personal.compared": "Found copy compared with personal copies", "personal.look": "Comparison counted by a witness", "personal.fits": "Wording fits a personal copy", "personal.together": "Wording fits several personal copies together",
  "handin.link": "Link to hand in copies made", "handin.ended": "Link to hand in copies ended", "web.added": "Public web: added to the list", "web.removed": "Public web: taken off the list", "web.gone": "Copy no longer on a public page", "web.copy_opened": "Kept copy of a public page opened",
  "takedown.prepared": "Request to remove a copy written", "takedown.sent": "Request to remove a copy sent", "takedown.closed": "Request to remove a copy closed", "document.committed": "Fingerprints of a document put in the log",
  "mail.sent": "Mail sent", "mail.received": "Mail received", "mail.file_saved": "File saved from mail", "mail.blocked": "Mail stopped", "mail.domain": "Mail addresses changed", "server.version": "Server version changed", "log.times_corrected": "Stored times corrected to the log's", "evidence.renewed": "Evidence renewed", "evidence.policy": "Algorithm dates set",
  "privacy.policy": "Privacy notice set", "notice.answered": "Answer to the privacy notice", "privacy.request": "Privacy request", "privacy.reply": "Answer to a privacy request", "privacy.erased": "Personal data erased", "witness.added": "Witness added",
  "soc.viewed": "Looked at by the security team", "soc.case": "Case note", "audit.checked": "Whole log checked", "package.made": "Evidence package made", "records.sealed": "Marks put on the database", "records.changed": "Tables changed", "records.accepted": "Database accepted as it is", "records.broken": "Database changed from outside", "log.head": "Log head signed"};
/* with whom a document is shared, and until when (sharing.py) */
const WITH = {role: "Role", group: "Group", person: "Person"}, until = t => t == null ? "no end" : "until " + brief(t);
const word = k => { const w = WORDS[k] || String(k || "entry").replace(/[._]/g, " "); return w[0].toUpperCase() + w.slice(1); };
const group = k => k === "document.released" || k === "key.released" ? "out" : /^finding\.|^hint\.|^personal\.(fits|together)|^mail\.blocked|^records\.broken/.test(k || "") ? "find" : "rest";
/* the only four states a record can have, each the result of a check (workspaces.py) */
const STATES = {verified: ["Verified", "good"], pending: ["Pending", "wait"], failed: ["Failed", "wrong"], historical: ["Historical", ""]};

const shape = (tag, given) => { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const k in given) e.setAttribute(k, given[k]); return e; };
const icon = (name, cls = "i") => { const s = shape("svg", {viewBox: "0 0 24 24", class: cls, "aria-hidden": "true"}); s.append(shape("path", {d: ICONS[name]})); return s; };
/* the mark: a piece of evidence (copper) inside its seal (teal) */
function brand() { const s = shape("svg", {viewBox: "0 0 32 32", class: "mark", "aria-hidden": "true"}); s.append(shape("path", {d: "M11 10h7l3 3v9H11z"}), shape("circle", {cx: 16, cy: 16, r: 13.5})); return s; }
const pill = (text, cls = "", name) => { const p = el("span", null, "pill " + cls); p.append(icon(name || {good: "verified", wrong: "failed", wait: "pending"}[cls] || "alone"), text); return p; };
const statePill = s => pill(STATES[s][0], STATES[s][1], s);

// ---- motion ----
const calm = matchMedia("(prefers-reduced-motion: reduce)"), A = window.anime;
const still = () => !A || calm.matches || document.hidden;
const bounce = A ? A.spring({bounce: .14, duration: 380}) : null, soft = "out(4)";
function move(what, how) {
  if (still() || !what || what.length === 0) { how.onComplete?.(); return null; }
  return A.animate(what, {...how, onComplete: a => { A.utils.cleanInlineStyles(a); how.onComplete?.(a); }});
}
const enter = (what, y = 8, step = 24) => move(what, {opacity: {from: 0}, y: {from: y}, duration: 360, ease: soft, delay: still() ? 0 : A.stagger(step)});
const shake = what => move(what, {x: [0, -5, 4, -2, 0], duration: 300, ease: "linear"});
const pop = what => move(what, {scale: {from: .8}, opacity: {from: 0}, duration: 320, ease: bounce});
const draw = (what, how = {}) => still() ? null : A.animate(A.svg.createDrawable(what), {draw: ["0 0", "0 1"], duration: 420, ease: "out(3)", ...how});
function tick(ok = true) { const s = icon(ok ? "check" : "close", "i tick"); draw(s.querySelectorAll("path"), {duration: 340}); return s; }
/* a number runs to its new value; readers hear only the end */
function count(node, to) {
  const from = +(node.dataset.n || 0); node.dataset.n = to; node.setAttribute("aria-label", to);
  if (still() || from === to) { node.textContent = to.toLocaleString(); return; }
  const o = {n: from}; A.animate(o, {n: to, duration: 700, ease: "out(4)", onUpdate: () => node.textContent = Math.round(o.n).toLocaleString(), onComplete: () => node.textContent = to.toLocaleString()});
}
/* a changed value is marked for a moment, so that the change itself is seen */
const changed = (what, colour = "#55a69b") => still() || !what ? null : A.animate(what, {backgroundColor: [colour + "55", colour + "00"], duration: 1600, ease: "out(2)", onComplete: A.utils.cleanInlineStyles});
function hash(node, text) { const old = node.dataset.h; node.dataset.h = text; node.textContent = text; if (old && old !== text) changed(node); }

// ---- light and dark ----
const THEMES = ["dark", "light", "auto"], theme = () => THEMES.includes(localStorage.getItem("lt-look")) ? localStorage.getItem("lt-look") : "dark";
const dress = t => { document.documentElement.style.colorScheme = t === "auto" ? "light dark" : t; };
dress(theme());
function themeButton(b) {
  const show = () => { b.replaceChildren(icon(theme())); b.title = b.ariaLabel = "Colours: " + {auto: "as the system", light: "light", dark: "dark"}[theme()] + ". Press to change"; };
  show();
  b.addEventListener("click", () => {
    const next = THEMES[(THEMES.indexOf(theme()) + 1) % 3], change = () => { localStorage.setItem("lt-look", next); dress(next); show(); dispatchEvent(new Event("lt-theme")); };
    if (still() || !document.startViewTransition) change(); else document.startViewTransition(change);
  });
}
/* a colour of the design system as the canvas libraries need it */
const colour = name => { const s = el("span"); s.style.color = `var(--${name})`; document.body.append(s); const c = getComputedStyle(s).color; s.remove(); return c; };
