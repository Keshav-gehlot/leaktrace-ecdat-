/* Shared by the console and the 3D view: small helpers, icons, light and dark, and all motion (anime.js).
   Every motion starts somewhere else and ends in the page's normal state. So when a person has asked
   their system for less motion, or anime.js is missing, it is left out and nothing is lost. */
"use strict";
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };
const when = t => new Date(t * 1000).toLocaleString();
const WORDS = {"account.created": "Person added", "account.address": "Address changed", "account.role": "Role changed", "keys.enrolled": "Signing keys added", "user.token_issued": "Sign-in token made", "user.password_set": "Password set", "user.tokens_revoked": "Signed out",
  "document.registered": "Document added", "document.roles": "Roles of a document changed", "document.released": "Document handed over", "device.enrolled": "Device added", "device.revoked": "Device removed", "access.denied": "Access refused",
  "finding.device": "Copy found on a device", "finding.public": "Copy found on a public page", "finding.reported": "Copy handed in", "finding.identified": "Test mark read", "report.received": "Handed in a copy",
  "mail.sent": "Mail sent", "mail.received": "Mail received", "mail.file_saved": "File saved from mail", "mail.blocked": "Mail stopped", "mail.domain": "Mail addresses changed", "evidence.renewed": "Evidence renewed", "evidence.policy": "Algorithm dates set",
  "privacy.policy": "Privacy notice set", "notice.answered": "Answer to the privacy notice", "privacy.request": "Privacy request", "privacy.reply": "Answer to a privacy request", "privacy.erased": "Personal data erased", "witness.added": "Witness added",
  "soc.viewed": "Looked at by the security team", "soc.case": "Case note"};
const word = k => { const w = WORDS[k] || String(k || "entry").replace(/[._]/g, " "); return w[0].toUpperCase() + w.slice(1); };
const group = k => k === "document.released" ? "out" : /^finding\.|^mail\.blocked/.test(k || "") ? "find" : "rest";

const ICONS = {home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z", mail: "M3 6h18v12H3z M3 7l9 7 9-7", alerts: "M12 4l9 16H3z M12 10v4 M12 17v.01", files: "M6 3h8l5 5v13H6z M14 3v5h5 M9 13h6 M9 17h4",
  people: "M9 11a3.500 3.500 0 100-7 3.500 3.500 0 000 7z M2.500 20c.6-3.600 3.200-5.500 6.500-5.500s5.900 1.900 6.500 5.500 M16 4.600a3.500 3.500 0 010 6 M18 15c2 .7 3.200 2.300 3.500 5", devices: "M4 5h16v11H4z M2 19h20",
  privacy: "M12 3l8 3v6c0 4.500-3.300 7.700-8 9-4.700-1.300-8-4.500-8-9V6z M9 12l2 2 4-4", evidence: "M20 11a8 8 0 00-14.500-4L3 9 M3 4v5h5 M4 13a8 8 0 0014.500 4L21 15 M21 20v-5h-5", report: "M5 21V4h12l-2 4 2 4H5",
  log: "M3 8h6v8H3z M15 8h6v8h-6z M9 12h6", me: "M12 12a4 4 0 100-8 4 4 0 000 8z M4.500 20.500c.8-4 3.800-6 7.500-6s6.700 2 7.500 6", search: "M11 18a7 7 0 100-14 7 7 0 000 14z M20.500 20.500L16 16",
  light: "M12 16a4 4 0 100-8 4 4 0 000 8z M12 2.500v2 M12 19.500v2 M2.500 12h2 M19.500 12h2 M5.300 5.300l1.400 1.400 M17.300 17.300l1.400 1.400 M5.300 18.700l1.400-1.400 M17.300 6.700l1.400-1.400", dark: "M20 14.500A8.500 8.500 0 019.500 4a8.500 8.500 0 1010.500 10.500z",
  auto: "M12 3a9 9 0 100 18 9 9 0 000-18z M12 3v18 M12 8l7-1 M12 13h9 M12 18h6", close: "M6 6l12 12 M18 6L6 18", check: "M5 12.500l4.500 4.500L19 7.500", copy: "M9 9h11v11H9z M5 15H4V4h11v1", save: "M12 4v11 M7 11l5 5 5-5 M4 20h16",
  up: "M12 16V5 M7 10l5-5 5 5 M4 20h16", leave: "M14 4h5v16h-5 M4 12h11 M11 8l4 4-4 4", plus: "M12 5v14 M5 12h14", reply: "M9 7l-5 5 5 5 M4 12h10c4 0 6 2.500 6 6", bin: "M4 7h16 M9 7V4h6v3 M6 7l1 13h10l1-13",
  send: "M21 3L10 14 M21 3l-7 18-4-7-7-4z", eye: "M2.500 12S6 5.500 12 5.500 21.500 12 21.500 12 18 18.500 12 18.500 2.500 12 2.500 12z M12 15a3 3 0 100-6 3 3 0 000 6z", cube: "M12 3l8 4.500v9L12 21l-8-4.500v-9z M4 7.500l8 4.500 8-4.500 M12 12v9",
  play: "M7 4.500l12 7.500-12 7.500z", clip: "M20 11l-8.500 8.500a5 5 0 01-7-7L13 4a3.300 3.300 0 015 5l-8.500 8.500a1.700 1.700 0 01-2.500-2.500L15 7.500", back: "M19 12H5 M11 6l-6 6 6 6"};
ICONS.documents = ICONS.files;
const shape = (tag, given) => { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const k in given) e.setAttribute(k, given[k]); return e; };
const icon = (name, cls = "i") => { const s = shape("svg", {viewBox: "0 0 24 24", class: cls, "aria-hidden": "true"}); s.append(shape("path", {d: ICONS[name]})); return s; };
/* the mark: an entry inside its seal */
function brand() { const s = shape("svg", {viewBox: "0 0 32 32", class: "mark", "aria-hidden": "true"}); s.append(shape("rect", {x: 10, y: 10, width: 12, height: 12, rx: 3}), shape("circle", {cx: 16, cy: 16, r: 13.5})); return s; }

// ---- motion ----
const calm = matchMedia("(prefers-reduced-motion: reduce)"), A = window.anime;
const still = () => !A || calm.matches || document.hidden;
const bounce = A ? A.spring({bounce: .32, duration: 420}) : null, soft = "out(4)";
function move(what, how) {
  if (still() || !what || what.length === 0) { how.onComplete?.(); return null; }
  return A.animate(what, {...how, onComplete: a => { A.utils.cleanInlineStyles(a); how.onComplete?.(a); }});
}
const enter = (what, y = 16, step = 45) => move(what, {opacity: {from: 0}, y: {from: y}, duration: 520, ease: soft, delay: still() ? 0 : A.stagger(step)});
const shake = what => move(what, {x: [0, -7, 6, -4, 3, 0], duration: 380, ease: "linear"});
const pop = what => move(what, {scale: {from: .5}, opacity: {from: 0}, duration: 420, ease: bounce});
const draw = (what, how = {}) => still() ? null : A.animate(A.svg.createDrawable(what), {draw: ["0 0", "0 1"], duration: 420, ease: "out(3)", ...how});
function tick(ok = true) { const s = icon(ok ? "check" : "close", "i tick"); draw(s.querySelectorAll("path"), {duration: 340}); return s; }
/* a number runs to its new value; readers hear only the end */
function count(node, to) {
  const from = +(node.dataset.n || 0); node.dataset.n = to; node.setAttribute("aria-label", to);
  if (still() || from === to) { node.textContent = to.toLocaleString(); return; }
  const o = {n: from}; A.animate(o, {n: to, duration: 700, ease: "out(4)", onUpdate: () => node.textContent = Math.round(o.n).toLocaleString(), onComplete: () => node.textContent = to.toLocaleString()});
}
/* a changed hash is seen to change */
function hash(node, text) {
  const old = node.dataset.h; node.dataset.h = text; node.textContent = text;
  if (!still() && old && old !== text) A.animate(node, {textContent: A.scrambleText({text, chars: "0123456789abcdef", from: "left", revealRate: 160, settleDuration: 220}), onComplete: () => node.textContent = text});
}
document.addEventListener("pointermove", e => { const b = e.target.closest?.("button,.button"); if (b) { const r = b.getBoundingClientRect(); b.style.setProperty("--mx", e.clientX - r.left + "px"); b.style.setProperty("--my", e.clientY - r.top + "px"); } }, {passive: true});

// ---- light and dark ----
const THEMES = ["auto", "light", "dark"], theme = () => localStorage.getItem("lt-theme") || "auto";
const dress = t => { document.documentElement.style.colorScheme = t === "auto" ? "light dark" : t; };
dress(theme());
function themeButton(b) {
  const show = () => { b.replaceChildren(icon(theme())); b.title = b.ariaLabel = "Colours: " + {auto: "as the system", light: "light", dark: "dark"}[theme()] + ". Press to change"; };
  show();
  b.addEventListener("click", () => {
    const next = THEMES[(THEMES.indexOf(theme()) + 1) % 3], r = b.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
    const change = () => { localStorage.setItem("lt-theme", next); dress(next); show(); dispatchEvent(new Event("lt-theme")); };
    if (still() || !document.startViewTransition) { change(); pop(b.firstChild); return; }
    document.startViewTransition(change).ready.then(() => document.documentElement.animate({clipPath: [`circle(0 at ${x}px ${y}px)`, `circle(${Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y))}px at ${x}px ${y}px)`]},
      {duration: 480, easing: "cubic-bezier(.4,0,.2,1)", pseudoElement: "::view-transition-new(root)"})).catch(() => {});
  });
}
