/* Look at a document that may not be saved: one picture per page, drawn on the server with the person's name on it (viewer.py). */
"use strict";
const LOOK = {doc: "", session: "", page: 1, pages: 1, busy: false, timer: 0};

function lookAt(f) {
  Object.assign(LOOK, {doc: f.doc_id, session: [...crypto.getRandomValues(new Uint8Array(12))].map(x => x.toString(16).padStart(2, "0")).join(""), page: 1, pages: 1, busy: false});
  $("vtitle").textContent = f.title; $("vpage").removeAttribute("src"); $("vnote").textContent = "";
  $("viewer").showModal(); return showPage(1);
}
async function showPage(n) {
  if (LOOK.busy) return; LOOK.busy = true; const mine = LOOK.session, over = () => LOOK.session !== mine;      // closed, or another document is open by now
  const box = $("vbox"); box.setAttribute("aria-busy", "true"); box.classList.add("loading");
  try {
    const p = await api("/files/" + encodeURIComponent(LOOK.doc) + "/view?page=" + n + "&session=" + mine); if (over()) return; const img = $("vpage"), first = !LOOK.timer && n === 1;
    img.src = "data:image/png;base64," + p.png_b64; img.alt = "Page " + p.page + " of " + p.pages + " of " + $("vtitle").textContent;
    LOOK.page = p.page; LOOK.pages = p.pages; $("vcount").textContent = "Page " + p.page + " of " + p.pages; box.scrollTop = 0;
    $("vback").disabled = p.page <= 1; $("vnext").disabled = p.page >= p.pages;
    $("vnote").textContent = [p.note, "Your name and a code are on every page; a photo of it leads back to log entry " + p.log_index + ".", p.ends ? "You can look until " + when(p.ends) + "." : ""].filter(Boolean).join(" ");
    clearTimeout(LOOK.timer); if (p.ends) LOOK.timer = setTimeout(() => { $("viewer").close(); say("Your time for this document is over."); showFiles(); }, Math.min(2 ** 31 - 1, Math.max(0, p.ends * 1000 - Date.now())));
    if (first) showLog();
  } catch (e) { if (over()) return; $("vnote").textContent = e.message; if (!$("vpage").getAttribute("src")) $("vcount").textContent = "Nothing to show"; }
  finally { if (!over()) { LOOK.busy = false; box.removeAttribute("aria-busy"); box.classList.remove("loading"); } }
}
/* a screenshot tool takes the focus first: then there is nothing to see. A camera does not */
const cover = () => $("vbox").classList.toggle("covered", $("viewer").open && !document.hasFocus());
addEventListener("blur", cover); addEventListener("focus", cover); document.addEventListener("visibilitychange", cover);
$("vback").onclick = () => showPage(LOOK.page - 1); $("vnext").onclick = () => showPage(LOOK.page + 1); $("vclose").onclick = () => $("viewer").close();
$("viewer").addEventListener("close", () => { cover(); clearTimeout(LOOK.timer); LOOK.timer = 0; LOOK.session = ""; $("vpage").removeAttribute("src"); });
$("viewer").addEventListener("keydown", e => { if (e.key === "ArrowRight" && LOOK.page < LOOK.pages) showPage(LOOK.page + 1); if (e.key === "ArrowLeft" && LOOK.page > 1) showPage(LOOK.page - 1); });
