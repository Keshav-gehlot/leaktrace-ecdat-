/* The page behind a link for people without an account (handin.py). The link's secret stands after the '#' and goes only into
   the header of a request, never into an address. */
"use strict";
const MOST = 23 * 2 ** 20, secret = location.hash.slice(1), form = $("give"), f = form.elements;
async function call(path, body) {
  const r = await fetch(path, {method: body ? "POST" : "GET", headers: {Authorization: "Bearer " + secret}, body: body && JSON.stringify(body)});
  const out = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(out.error || "The server did not take it. Please try again later."), {closed: r.status === 403});
  return out;
}
const packed = file => new Promise((done, no) => { const r = new FileReader(); r.onload = () => done(r.result.slice(r.result.indexOf(",") + 1)); r.onerror = () => no(new Error(file.name + " could not be read")); r.readAsDataURL(file); });
function closed(why) { for (const id of ["open", "privacy", "done"]) $(id).hidden = true; $("why").textContent = why; $("closed").hidden = false; enter([$("closed")]); }

$("top").prepend(brand());
const drop = document.querySelector(".drop"), words = drop.querySelector("span"), empty = words.textContent; drop.prepend(icon("up"));
const chosen = () => { const all_ = [...f.files.files]; $("trouble").textContent = ""; drop.classList.remove("over"); drop.classList.toggle("chosen", all_.length > 0); words.textContent = all_.map(x => x.name).join(", ") || empty; };
f.files.addEventListener("change", chosen); form.addEventListener("reset", () => setTimeout(chosen));
for (const [e, over] of [["dragenter", 1], ["dragover", 1], ["dragleave", 0], ["drop", 0]]) drop.addEventListener(e, () => drop.classList.toggle("over", !!over));

form.addEventListener("submit", async e => {
  e.preventDefault(); const b = $("send"), files = [...f.files.files], text = f.text.value.trim(), source = f.source.value; let sent = 0;
  if (b.dataset.state === "busy") return;
  $("trouble").textContent = ""; b.dataset.state = "busy"; b.setAttribute("aria-busy", "true");
  try {
    if (!files.length && !text) throw new Error("Choose a file, or write the text or the code.");
    const big = files.find(x => x.size > MOST); if (big) throw new Error(big.name + " is too large. At most 23 MB per file.");
    for (const x of files) { await call("/hand-in", {content_b64: await packed(x), source}); sent++; }
    if (text) await call("/hand-in", {text, source});
    form.reset(); $("open").hidden = true; $("done").hidden = false; enter([$("done")]);
  } catch (x) {
    if (x.closed) closed(x.message);
    else { $("trouble").textContent = x.message + (sent ? " " + sent + " of " + files.length + " files arrived before that." : ""); shake(form); }
  } finally { delete b.dataset.state; b.removeAttribute("aria-busy"); }
});
$("more").onclick = () => { $("done").hidden = true; $("open").hidden = false; enter([$("open")]); f.source.focus(); };

call("/hand-in/about").then(a => {
  $("whose").textContent = "This link is for people who came across a copy of a document that belongs to " + a.organisation + ". You do not need an account." + (a.ends ? " The link works until " + brief(a.ends) + "." : "");
  $("kept").textContent = "It goes to " + a.organisation + " (" + a.contact + "). The file is compared with the protected documents by a program and then deleted. Kept are a fingerprint (hash) of it, the time, what you write about where you saw it, and whether it matched"
    + (a.keep_days ? ", for " + a.keep_days + " days, or longer while a case is open" : "") + ". Your name and your network address are not recorded. If you want an answer, write how to reach you next to where you saw it.";
  $("open").hidden = $("privacy").hidden = false; enter([$("open"), $("privacy")]);
}).catch(x => closed(x.closed || !secret ? "It has ended, or it was not copied whole. Ask whoever gave it to you for a new one." : "The server cannot be reached just now. Please try again later."));
