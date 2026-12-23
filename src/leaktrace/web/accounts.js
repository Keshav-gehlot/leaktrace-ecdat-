/* Connected work accounts (connect.py): on a person's own page, and the administrator's list. */
"use strict";
const mayRead = (p, work) => p === "mail" ? "Mail you send from now on: who it goes to, and the message itself only if that is somebody outside " + work + ". Never mail you receive." : "Drive: the list of files you own and who can open them, and a file itself only if somebody outside " + work + " or anyone with the link can open it.";
/* what Google sent the browser back with. Taken out of the address at once, used once after signing in */
let answer = (() => {
  const q = new URLSearchParams(location.search); if (!q.get("state") || !(q.get("code") || q.get("error"))) return null;
  history.replaceState(null, "", location.pathname + location.hash); return {code: q.get("code") || "", state: q.get("state"), error: q.get("error")};
})();
async function finishConnecting() {
  if (!answer || kind === "admin") return; const a = answer; answer = null; go("me");
  if (a.error) return say(a.error === "access_denied" ? "You did not allow it at Google, so nothing was connected." : "Google did not connect the account (" + a.error + ").", true);
  const got = await api("/connections/google/finish", {code: a.code, state: a.state}); await openAccounts(); await showLog(); say("Connected: " + got.address + ". The first look starts now.");
}
function connection(x, every, admin) {
  const c = el("article", null, "ask"), h = el("div", null, "head"), t = el("div"), dl = el("dl"); t.append(el("h3", x.address), el("p", (admin ? x.name + ", " : "") + x.reads.map(p => READS[p]).join(" and "), "soft"));
  h.append(t, x.broken ? pill("Connection ended", "wrong") : x.trouble.startsWith("paused") ? pill("Paused", "wait") : x.checked ? pill("Connected", "good") : pill("First look is running", "wait")); c.append(h);
  list(dl, [["Last look", x.checked ? stamp(x.checked) : "not yet"], ["Opened so far", many(x.opened, "message or file", "messages or files")], ["Copies found", String(x.found)], ...(x.waiting ? [["Still to look at", String(x.waiting)]] : []), ...(x.trouble ? [["Note", x.trouble]] : [])]);
  c.append(dl, row(...[admin || x.broken ? null : button("Look now", async () => { await api("/connections/" + x.id + "/check", {}); say("Looking. New results appear here in a moment."); setTimeout(() => run(again), 2500); }, "renew"),
    button("Disconnect", async () => { if (await ask({title: "Disconnect " + x.address + "?", text: x.at === "google" ? "Nothing more is read, and Google is told to end the permission. What was recorded before stays until its keeping time is over." : "Nothing more is read and the app password is deleted here. Delete it at your mail provider too.", yes: "Disconnect", danger: true})) { await api("/connections/" + x.id + "/remove", {}); await again(); await showLog(); say("Disconnected."); } }, null, "quiet danger")].filter(Boolean)));
  const again = () => admin ? openAccountDesk() : openAccounts(); return c;
}
async function openAccounts() {
  const r = await api("/connections"), box = $("accounts"), work = r.domains.join(", "), google = r.google ? r.on : [], parts = [];
  $("mailboxform").hidden = !(r.mailbox && r.on.includes("mail"));
  if (!r.on.length || !google.length && $("mailboxform").hidden) { $("mailboxform").hidden = true; return box.replaceChildren(el("p", r.on.length ? "Your organisation has allowed this, but it is not set up on the server yet." : "Your organisation has not switched this on. No mail or Drive account is looked at.", "soft")); }
  box.replaceChildren(el("p", "You can let LeakTrace look for protected documents that leave through your work account. This is your choice, it can only read, and you can stop at any time. Only accounts at " + work + "."), ...r.connections.map(x => connection(x, r.every)));
  if (google.length) {
    const ticks = google.map(p => { const l = el("label", null, "check full"), i = el("input"); i.type = "checkbox"; i.checked = true; i.value = p; l.append(i, el("span", mayRead(p, work))); return l; });
    parts.push(...ticks, row(button("Connect with Google", async () => {
      const want = ticks.map(l => l.firstChild).filter(i => i.checked).map(i => i.value); if (!want.length) throw new Error("tick what LeakTrace may read"); location.assign((await api("/connections/google", {parts: want})).url);
    }, "connect", ""), el("span", "You sign in at Google, and Google asks you once more.", "soft")));
  }
  box.append(...parts); if (!$("mailboxform").hidden) box.append(el("p", "Another mail account: " + mayRead("mail", work), "soft"));
}
async function openAccountDesk() {
  const r = await api("/connections"), box = $("accountdesk"), dl = el("dl"), setup = el("span"); setup.append("Allow this return address at Google: ", el("code", r.return_address));
  list(dl, [["What people may connect", r.on.length ? r.on.map(p => READS[p]).join(" and ") + ", at " + r.domains.join(", ") : "nothing: switched off in the privacy notice"], ["Google", r.google ? setup : "not set up (services.txt)"], ["Mail server", r.mailbox ? "set up" : "not set up (services.txt)"]]);
  box.replaceChildren(dl, row(button("Change it in the privacy notice", () => go("settings", "", {tab: "privacy"}), "privacy")), ...(r.connections.length ? r.connections.map(x => connection(x, r.every, true)) : [nothing(r.on.length ? "Nobody has connected an account yet. Each person does it on their own page." : "Switched off, so no account is looked at.", "connect")]));
}
