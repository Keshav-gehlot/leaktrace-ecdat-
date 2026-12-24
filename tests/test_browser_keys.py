"""The console's own cryptography (web/pq.min.js, web/keys.js) against NIST's vectors and against the Python side."""
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from leaktrace import pqcore
from leaktrace.central import _seal, ack_from, enrol_message, receipt_from, receipt_json
from leaktrace.merkle import MerkleLog
from leaktrace.pqcore import MLDSASigner, Recipient, wrap
from leaktrace.receipts import acknowledge, issue, key_id, verify_acknowledged

WEB = Path(pqcore.__file__).with_name("web")
V = json.loads((Path(__file__).parent / "fixtures" / "acvp" / "pq_vectors.json").read_text())["cases"]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(not NODE or int(subprocess.run([NODE, "-p", "process.versions.node.split('.')[0]"], capture_output=True, text=True).stdout or 0) < 20,
                                reason="needs Node.js 20 or newer")


def js(code: str, given=None):
    """Run a piece of JavaScript with the two files loaded; what it returns comes back."""
    whole = (WEB / "pq.min.js").read_text(encoding="utf-8") + "\n" + (WEB / "keys.js").read_text(encoding="utf-8") + f"""
const given = JSON.parse(require("fs").readFileSync(0, "utf8")), {{hex, unhex}} = Keys;
(async () => {{ {code} }})().then(x => console.log(JSON.stringify(x)), e => {{ console.log(JSON.stringify({{error: e.message}})); }});"""
    with tempfile.TemporaryDirectory() as d:        # as a file: a command line on Windows holds at most 32,767 characters
        script = Path(d) / "test.cjs"
        script.write_text(whole, encoding="utf-8")
        out = subprocess.run([NODE, str(script)], input=json.dumps(given), capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr[-800:]
    return json.loads(out.stdout)


def test_the_browser_library_passes_the_nist_vectors():
    kinds = {k: v for k, v in V.items() if k.startswith(("mldsa87", "mlkem1024"))}
    assert kinds
    got = js("""
const D = PQ.ml_dsa87, K = PQ.ml_kem1024, out = {};
for (const [name, cases] of Object.entries(given)) out[name] = cases.map(c => {
  const u = Object.fromEntries(Object.entries(c).map(([k, v]) => [k, typeof v === "string" && /^[0-9a-f]*$/i.test(v) ? unhex(v.toLowerCase()) : v]));
  if (name.includes("keygen")) { const k = u.seed ? D.keygen(u.seed) : K.keygen(new Uint8Array([...u.d, ...u.z])); return hex(k.publicKey); }
  if (name.includes("sigver")) { try { return D.verify(u.signature, u.message, u.pk, {context: u.context || new Uint8Array(0)}); } catch { return false; } }
  return null;
});
return out;""", kinds)
    checked = 0
    for name, cases in kinds.items():
        for c, g in zip(cases, got[name]):
            if g is not None:
                want = c.get("testPassed") if "sigver" in name else (c.get("pk") or c.get("ek")).lower()
                assert g == want, name
                checked += 1
    assert checked


@pytest.fixture(scope="module")
def alice():
    return MLDSASigner(seed=b"a" * 32), Recipient(seed=b"b" * 64)


SEEDS = {"sign": (b"a" * 32).hex(), "box": (b"b" * 64).hex()}
MINE = "const keys = await Keys.from({sign: unhex(given.sign), box: unhex(given.box)});"


def test_the_same_seeds_give_the_same_keys_and_ids(alice):
    s, box = alice
    got = js(MINE + "return [hex(keys.sign.publicKey), hex(keys.box.publicKey), hex(keys.id), hex(keys.boxId)];", SEEDS)
    assert got == [s.public_key().hex(), box.public_key().hex(), key_id(s.alg, s.public_key()).hex(), key_id(box.alg, box.public_key()).hex()]


def test_what_the_browser_signs_verifies_on_the_server(alice):
    s, box = alice
    dist = MLDSASigner(seed=b"d" * 32)
    e, a = js(MINE + "return [Keys.enrolment(keys), Keys.acknowledge(keys, given.doc, given.session, given.at, unhex(given.dist))];",
              SEEDS | {"doc": "ВEDARF-é-1", "session": "s-1", "at": 1_800_000_000, "dist": key_id(dist.alg, dist.public_key()).hex()})
    keys = (e["alg"], bytes.fromhex(e["public_key"]), e["kem_alg"], bytes.fromhex(e["kem_key"]))
    assert pqcore.DSA_VERIFIERS["ml-dsa-87"](s.public_key(), enrol_message(*keys), bytes.fromhex(e["signature"]))
    r = issue(MerkleLog(), dist, "ВEDARF-é-1".encode(), b"s-1", 1_800_000_000, ack_from(a), s.public_key())
    assert verify_acknowledged(r, {key_id(s.alg, s.public_key()): (s.alg, s.public_key())})
    assert ack_from(a).delivery_key_id == key_id(box.alg, box.public_key())


@pytest.fixture(scope="module")
def released(alice):
    """A receipt made by the server's code, and the document as the server seals it."""
    s, box = alice
    dist, log = MLDSASigner(seed=b"d" * 32), MerkleLog()
    log.append(b"something before it")
    ack = acknowledge(s, b"DOC-A", b"s-1", 1_800_000_000, key_id(dist.alg, dist.public_key()), box.alg, box.public_key())
    r = issue(log, dist, b"DOC-A", b"s-1", 1_800_000_000, ack, s.public_key())
    import base64
    w = wrap(box.public_key(), b"k" * 32, r.body())
    sealed = {"alg": w.alg, "kem_ciphertext": w.kem_ciphertext.hex(), "nonce": w.nonce.hex(), "ciphertext": w.ciphertext.hex(),
              "content_b64": base64.b64encode(_seal(b"k" * 32, "Grüße, ₹ 5".encode(), r.body())).decode()}
    j = receipt_json(r)
    return SEEDS | {"r": j, "sealed": sealed, "trust": {"alg": dist.alg, "public_key": dist.public_key().hex()},
                    "asked": {"doc": "DOC-A", "session": "s-1", "at": 1_800_000_000, "ack": j["ack"]}}, r


def test_the_browser_rebuilds_the_receipt_and_opens_the_document(released):
    given, r = released
    got = js(MINE + "return [hex(Keys.body(given.r)), await Keys.genuine(given.r, given.asked, given.trust), new TextDecoder().decode(await Keys.open(keys, given.r, given.sealed))];", given)
    assert got == [r.body().hex(), True, "Grüße, ₹ 5"] and receipt_from(given["r"]) == r


@pytest.mark.parametrize("part,value", [("document_id", "DOC-B"), ("session_id", "s-2"), ("issued_at", 1), ("log_index", 7), ("signature", "00" * 4627), ("key_id", "00" * 48)])
def test_a_receipt_for_something_else_is_not_taken(released, part, value):
    given, _ = released
    assert js("return await Keys.genuine(given.r, given.asked, given.trust);", given | {"r": given["r"] | {part: value}}) is False


def test_only_the_named_keys_open_the_document_and_only_with_its_receipt(released):
    given, _ = released
    open_ = MINE + "return hex(await Keys.open(keys, given.r, given.sealed));"
    assert js(open_, given | {"box": (b"c" * 64).hex()}) == {"error": "the key does not open with your keys"}
    assert js(open_, given | {"r": given["r"] | {"log_index": 9}}) == {"error": "the key does not open with your keys"}
    assert js(open_, given | {"sealed": given["sealed"] | {"content_b64": "A" * 80}}) == {"error": "the document was changed on its way"}
    assert "another kind" in js(open_, given | {"sealed": given["sealed"] | {"alg": "ml-kem-768"}})["error"]


def test_keys_are_kept_under_the_passphrase():
    got = js("""
const keys = await Keys.make(), kept = await Keys.lock(keys, "nine green bottles"), text = JSON.stringify(kept), back = await Keys.unlock(JSON.parse(text), "nine green bottles");
const no = async f => { try { await f(); return "opened"; } catch (e) { return e.message; } };
return {same: hex(back.sign.secretKey) === hex(keys.sign.secretKey) && hex(back.box.secretKey) === hex(keys.box.secretKey),
  seed_inside: text.includes(hex(keys.seeds.sign)) || text.includes(hex(keys.seeds.box)), rounds: kept.rounds,
  wrong: await no(() => Keys.unlock(kept, "ten green bottles")), renamed: await no(() => Keys.unlock({...kept, key_id: "00".repeat(48)}, "nine green bottles")),
  weak: await no(() => Keys.unlock({...kept, rounds: 1}, "nine green bottles")), other: await no(() => Keys.unlock({}, "x"))};""")
    assert got == {"same": True, "seed_inside": False, "rounds": 600000, "wrong": "the passphrase is not right", "renamed": "the passphrase is not right",
                   "weak": "this is not a backup of LeakTrace keys", "other": "this is not a backup of LeakTrace keys"}


def test_the_browser_and_the_apps_read_each_other_s_backups(tmp_path):
    from leaktrace import fetch
    asked = []

    def http(method, path, body):
        asked.append(path)
        return [] if method == "GET" else {"key_id": key_id("ml-dsa-87", bytes.fromhex(body["public_key"])).hex()}
    out = js("const keys = await Keys.make(); return [await Keys.lock(keys, given), hex(keys.box.publicKey)];", "nine gréen bottles")
    kid, own = fetch.bring(http, tmp_path / "a", out[0], "nine gréen bottles")
    assert own and kid == out[0]["key_id"] and fetch.my_keys(tmp_path / "a")[1].public_key().hex() == out[1] and asked == ["/me/keys"] * 2
    back = js("const k = await Keys.unlock(given[0], given[1]); return hex(k.box.publicKey);", [fetch.back_up(tmp_path / "a", "another long one"), "another long one"])
    assert back == out[1]


# what the page wrote until 24 December 2026; the seeds are b"a" * 32 and b"b" * 64, the passphrase is "nine green bottles"
OLD = Path(__file__).parent / "fixtures" / "browser-keys-v1.json"


def test_a_backup_from_before_still_opens(alice, tmp_path):
    from leaktrace import fetch
    old = json.loads(OLD.read_text())
    assert old["kind"] == "leaktrace-browser-keys" and js("return hex((await Keys.unlock(given, 'nine green bottles')).id);", old) == old["key_id"]
    kid, _ = fetch.bring(lambda m, p, b: [{"key_id": old["key_id"]}], tmp_path / "b", old, "nine green bottles")
    assert kid == key_id(alice[0].alg, alice[0].public_key()).hex()
