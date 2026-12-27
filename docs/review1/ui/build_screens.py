"""Renders the UI design screens to PNG (docs/review1/ui/*.png) with Playwright (Node).

Screens 1-2 are the real Sprint 1 interface (terminal output captured from the demo and
the ECDAT command). Screens 3-6 are greyscale wireframes of the Sprint 2 web console
(US-13), laid out on the same components as the architecture document.
Run: python docs/review1/ui/build_screens.py
"""
import html
import json
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent

TERM_CSS = """
body{margin:0;background:#e9e9e9;font-family:Inter,Helvetica,Arial,sans-serif}
.cap{font-size:15px;color:#222;padding:14px 18px 6px}
.term{margin:0 18px 18px;background:#14161a;color:#d8dde3;border-radius:8px;padding:16px 18px;
font:13px/1.45 "DejaVu Sans Mono",Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.term .ok{color:#8fd18f}.term .no{color:#f2a0a0}.term .h{color:#9cc7ff}.term .p{color:#9aa3ad}
"""


def term(title, cmd, text):
    out = []
    for line in html.escape(text).splitlines():
        cls = "ok" if "OK " in line or line.startswith("Done") else "no" if "REFUSED" in line \
            else "h" if line.startswith("[") else ""
        out.append(f'<span class="{cls}">{line}</span>' if cls else line)
    return (f'<html><head><style>{TERM_CSS}</style></head><body><div class="cap">{title}</div>'
            f'<div class="term"><span class="p">$ {html.escape(cmd)}</span>\n' + "\n".join(out) + "</div></body></html>")


WF_CSS = """
*{box-sizing:border-box}body{margin:0;background:#fff;font-family:Inter,Helvetica,Arial,sans-serif;color:#222}
.cap{font-size:15px;padding:14px 18px 8px;background:#e9e9e9}
.frame{display:grid;grid-template-columns:200px 1fr;min-height:560px;border-top:1px solid #bbb}
nav{background:#f1f1f1;border-right:1px solid #ccc;padding:16px 12px;font-size:13px}
nav b{display:block;margin-bottom:14px;font-size:14px}
nav div{padding:8px 10px;border-radius:6px;margin-bottom:4px;color:#555}
nav .on{background:#d6d6d6;color:#111;font-weight:600}
main{padding:20px 24px}
h2{font-size:18px;margin:0 0 4px}.sub{font-size:12px;color:#666;margin-bottom:16px}
.row{display:flex;gap:14px;margin-bottom:14px}.box{border:1px solid #bbb;border-radius:8px;padding:12px;flex:1;font-size:13px}
.lbl{font-size:11px;color:#666;text-transform:uppercase;letter-spacing:.04em;margin-bottom:6px}
.fld{border:1px solid #aaa;border-radius:6px;height:32px;margin-bottom:10px;background:#fafafa;font-size:12px;color:#888;padding:7px 9px}
.btn{display:inline-block;border:1px solid #333;border-radius:6px;padding:7px 14px;font-size:13px;margin-right:8px}
.btn.p{background:#333;color:#fff}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{border-bottom:1px solid #ddd;padding:7px 6px;text-align:left}
th{color:#666;font-weight:600}.tag{border:1px solid #888;border-radius:10px;padding:1px 8px;font-size:11px}
.note{font-size:11px;color:#666;margin-top:10px}.mono{font-family:"DejaVu Sans Mono",monospace;font-size:11px}
.chk div{padding:6px 0;border-bottom:1px dashed #ccc;font-size:13px}
"""
NAV = ["Releases", "Verify a receipt", "Request a key", "Witnesses", "Crypto inventory (ECDAT)"]


def wf(title, active, body):
    nav = "".join(f'<div class="{"on" if n == active else ""}">{n}</div>' for n in NAV)
    return (f'<html><head><style>{WF_CSS}</style></head><body><div class="cap">{title}</div>'
            f'<div class="frame"><nav><b>LeakTrace console</b>{nav}</nav><main>{body}</main></div></body></html>')


DEMO = (HERE / "demo_output.txt").read_text()
CUT = DEMO.index("[7]")         # two pictures: one would be taller than a page
SCREENS = {
    "01_demo_cli": term("Screen 1 (Sprint 1, built): end-to-end demo in the terminal. US-01 to US-06, US-09",
                        "python -m leaktrace.demo --out out/", DEMO[:CUT].rstrip()),
    "01_demo_cli_scan": term("Screen 1, continued: the demo ends with a scan of LeakTrace's own source. US-07 to US-09",
                             "python -m leaktrace.demo --out out/", DEMO[CUT:]),
    "02_ecdat_cli": term("Screen 2 (Sprint 1, built): ECDAT scan with signed CBOM. US-07, US-08",
                         "python -m ecdat tests/fixtures/ecdat_seeded -o cbom.json --target seeded --sign",
                         (HERE / "ecdat_output.txt").read_text()),
    "03_wf_releases": wf("Screen 3 (wireframe, Sprint 2): release a document and see its receipt. US-01, US-13", "Releases", """
<h2>Releases</h2><div class="sub">Every release is a signed receipt in the transparency log</div>
<div class="row"><div class="box"><div class="lbl">New release</div><div class="fld">Document: choose file…</div>
<div class="fld">Recipient (session)</div><span class="btn p">Encrypt and release</span><span class="btn">Cancel</span></div>
<div class="box"><div class="lbl">Last receipt</div><div class="mono">document  board-minutes-2027-01<br>session   recipient-alice/session-1<br>
time      2027-01-09 05:30 IST<br>log index 3 · tree size 4<br>key ID    9f2c…e41a (ML-DSA-87)</div><span class="btn">Download receipt</span></div></div>
<table><tr><th>Time</th><th>Document</th><th>Recipient</th><th>Log index</th><th>Witnessed</th></tr>
<tr><td>05:30</td><td>board-minutes-2027-01</td><td>alice</td><td>3</td><td><span class="tag">2 of 3</span></td></tr>
<tr><td>04:30</td><td>earlier-doc-2</td><td>bob</td><td>2</td><td><span class="tag">3 of 3</span></td></tr></table>
<div class="note">Sample rows. Fields map to Receipt(document_id, session_id, issued_at, log_index, alg, key_id).</div>"""),
    "04_wf_verify": wf("Screen 4 (wireframe, Sprint 2): verify a receipt against the witnessed log. US-02, US-03, US-05", "Verify a receipt", """
<h2>Verify a receipt</h2><div class="sub">Anyone can check a receipt without trusting the operator</div>
<div class="row"><div class="box"><div class="lbl">Receipt</div><div class="fld">Drop receipt file or paste…</div>
<div class="lbl">Against tree head</div><div class="fld">Latest witnessed head (size 4)</div><span class="btn p">Verify</span></div>
<div class="box chk"><div class="lbl">Result</div><div>✓ Signature verifies under distributor key</div><div>✓ Tree head signed by operator</div>
<div>✓ Cosigned by 2 of 3 witnesses (quorum k = 2)</div><div>✓ Inclusion proof: entry 3 of 4</div><div>✓ Consistent with the head you saw before</div></div></div>
<div class="note">Each line is one check from receipts.verify_logged and witness.verify_witnessed; a failed line shows the reason.</div>"""),
    "05_wf_key": wf("Screen 5 (wireframe, Sprint 2): recipient requests the document key. US-06", "Request a key", """
<h2>Request a key</h2><div class="sub">The gate releases the key only for a logged and witnessed release</div>
<div class="row"><div class="box"><div class="lbl">Evidence</div><div class="fld">Receipt ✓ loaded</div><div class="fld">Witnessed tree head ✓ fetched</div>
<div class="fld">Inclusion proof ✓ fetched</div><span class="btn p">Request key</span></div>
<div class="box chk"><div class="lbl">Gate decision</div><div>1 Receipt signature ✓</div><div>2 Known document ✓</div><div>3 Witness quorum ✓</div>
<div>4 Index inside tree ✓</div><div>5 Inclusion proof ✓</div><div>6 Recipient signed this release ✓</div><div style="border:0;padding-top:10px"><b>Key released</b> · document decrypted</div></div></div>
<div class="box" style="font-size:12px"><b>Refused example:</b> “tree head is not witnessed by a quorum” (1 of 2 cosignatures). The console shows the first failed check, as gate.GateRefused.reason does.</div>"""),
    "06_wf_inventory": wf("Screen 6 (wireframe, Sprint 2): cryptographic inventory from the signed CBOM. US-07, US-08", "Crypto inventory (ECDAT)", """
<h2>Crypto inventory</h2><div class="sub">CycloneDX 1.6 CBOM · signature ✓ verified · scanned 20 Dec 2026</div>
<div class="row"><div class="box"><div class="lbl">Quantum-vulnerable</div><div style="font-size:26px">3</div>RSA, ECDSA, Ed25519</div>
<div class="box"><div class="lbl">Classically broken</div><div style="font-size:26px">3</div>SHA-1, 3DES, RC4</div>
<div class="box"><div class="lbl">OK</div><div style="font-size:26px">4</div>AES-GCM, SHA-256, SHA-384, PBKDF2</div></div>
<table><tr><th>Algorithm</th><th>Class</th><th>Primitive</th><th>Where</th></tr>
<tr><td>RSA</td><td><span class="tag">vulnerable</span></td><td>pke</td><td class="mono">c/tls.c:6 · py/app.py:9</td></tr>
<tr><td>RC4</td><td><span class="tag">broken</span></td><td>stream-cipher</td><td class="mono">c/tls.c:7</td></tr>
<tr><td>AES-GCM</td><td><span class="tag">ok</span></td><td>ae</td><td class="mono">c/tls.c:4 · java/Crypto.java:6 · py/app.py:15</td></tr></table>
<div class="note">Counts and rows are the seeded test set’s real scan result (Screen 2).</div>"""),
}

for name, doc in SCREENS.items():
    (HERE / f"{name}.html").write_text(doc)
js = """const {chromium}=require('playwright');(async()=>{const b=await chromium.launch();
const p=await b.newPage({viewport:{width:1100,height:300},deviceScaleFactor:2});
for(const n of %s){await p.setViewportSize({width:n.endsWith('_scan')?1350:1100,height:300});await p.goto('file://%s/'+n+'.html');await p.screenshot({path:'%s/'+n+'.png',fullPage:true});}
await b.close();})();""" % (json.dumps(list(SCREENS)), HERE, HERE)
subprocess.run(["node", "-e", js], check=True)
for name in SCREENS:
    (HERE / f"{name}.html").unlink()
print("screens:", ", ".join(SCREENS))
