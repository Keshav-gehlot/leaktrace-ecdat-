/* A person's own keys in the browser, and the byte formats of receipts.py, pqcore.py and central.py.
   No page elements here, so tests/test_browser_keys.py can run this file without a browser.
   The seeds are kept encrypted under a passphrase and never leave this computer. What this cannot protect against:
   the server sends this very page, so a dishonest server could send another one. `leaktrace keys` and
   `leaktrace open --keys` do the same with a program that does not come from the server. */
"use strict";
const Keys = (() => {
  const SIGN = "ml-dsa-87", BOX = "ml-kem-1024", ROUNDS = 600000;      // PBKDF2 rounds: OWASP asks for 210,000 with SHA-512
  const utf8 = s => new TextEncoder().encode(s), random = n => crypto.getRandomValues(new Uint8Array(n));
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
  const unhex = s => { if (!/^([0-9a-f]{2})*$/.test(s)) throw new Error("not a hexadecimal value"); return Uint8Array.from(s.match(/../g) || [], x => parseInt(x, 16)); };
  const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out; };
  const u32 = n => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
  const u64 = n => { if (!Number.isSafeInteger(n) || n < 0) throw new Error("not a whole number"); const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
  const field = b => cat(u32(b.length), b), same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const keyId = async (alg, key) => new Uint8Array(await crypto.subtle.digest("SHA-384", cat(utf8(alg), new Uint8Array(1), key)));

  // ---- the keys ----
  async function from(seeds) {
    const s = PQ.ml_dsa87.keygen(seeds.sign), b = PQ.ml_kem1024.keygen(seeds.box);
    return {seeds, sign: s, box: b, id: await keyId(SIGN, s.publicKey), boxId: await keyId(BOX, b.publicKey)};
  }
  const make = () => from({sign: random(32), box: random(64)});
  // [hash, context]; the first is what is written, the second what this page wrote until December 2026. fetch.py reads and writes the same file
  const KINDS = {"leaktrace-keys/2": ["SHA-512", "leaktrace/keys/v2/"], "leaktrace-browser-keys/1": ["SHA-256", "leaktrace/browser-keys/v1/"]};
  const lockWith = async (hash, passphrase, salt, rounds) => crypto.subtle.deriveKey({name: "PBKDF2", hash, salt, iterations: rounds},
    await crypto.subtle.importKey("raw", utf8(passphrase.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]), {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
  /* the seeds under a passphrase, as text: for this browser's storage and for a backup file */
  async function lock(keys, passphrase) {
    const salt = random(16), nonce = random(12), id = hex(keys.id), [hash, context] = KINDS["leaktrace-keys/2"];
    const data = await crypto.subtle.encrypt({name: "AES-GCM", iv: nonce, additionalData: utf8(context + id)}, await lockWith(hash, passphrase, salt, ROUNDS), cat(keys.seeds.sign, keys.seeds.box));
    return {kind: "leaktrace-keys", version: 2, key_id: id, rounds: ROUNDS, salt: hex(salt), nonce: hex(nonce), data: hex(new Uint8Array(data))};
  }
  async function unlock(kept, passphrase) {
    const [hash, context] = KINDS[kept?.kind + "/" + kept?.version] || [];
    if (!hash || !(kept.rounds >= ROUNDS && kept.rounds <= 1e7)) throw new Error("this is not a backup of LeakTrace keys");
    let seeds;
    try {
      seeds = new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv: unhex(kept.nonce), additionalData: utf8(context + kept.key_id)}, await lockWith(hash, passphrase, unhex(kept.salt), kept.rounds), unhex(kept.data)));
    } catch { throw new Error("the passphrase is not right"); }
    const keys = await from({sign: seeds.slice(0, 32), box: seeds.slice(32, 96)});
    if (hex(keys.id) !== kept.key_id) throw new Error("these keys are damaged");
    return keys;
  }

  // ---- what is signed and what comes back ----
  /* central.enrol_message: the signature shows that both keys belong to the person who enrols them */
  function enrolment(keys) {
    const message = cat(utf8("leaktrace/enrol-keys/v1"), field(utf8(SIGN)), field(keys.sign.publicKey), field(utf8(BOX)), field(keys.box.publicKey));
    return {alg: SIGN, public_key: hex(keys.sign.publicKey), kem_alg: BOX, kem_key: hex(keys.box.publicKey), signature: hex(PQ.ml_dsa87.sign(message, keys.sign.secretKey))};
  }
  const ackFields = a => cat(field(utf8(a.alg)), field(unhex(a.key_id)), field(unhex(a.delivery_key_id)), field(unhex(a.mark_commitment)));
  /* receipts.acknowledge: the signature is for exactly this document, session, time and distributor */
  function acknowledge(keys, doc, session, at, distributor) {
    const ack = {alg: SIGN, key_id: hex(keys.id), delivery_key_id: hex(keys.boxId), mark_commitment: ""};
    const message = cat(utf8("leaktrace/ack/v1"), field(utf8(doc)), field(utf8(session)), u64(at), field(distributor), ackFields(ack));
    return {...ack, signature: hex(PQ.ml_dsa87.sign(message, keys.sign.secretKey))};
  }
  /* receipts.Receipt.body */
  const body = r => cat(utf8("leaktrace/receipt/v2"), field(utf8(r.alg)), field(unhex(r.key_id)), field(utf8(r.document_id)), field(utf8(r.session_id)), u64(r.issued_at), u64(r.log_index), ackFields(r.ack), field(unhex(r.ack.signature)));
  /* is this the receipt for what was signed, and signed by the distributor this browser was shown? */
  async function genuine(r, asked, trust) {
    const key = unhex(trust.public_key);
    if (trust.alg !== SIGN || r.alg !== SIGN) throw new Error("the server signs with " + trust.alg + ", which this page cannot check: use the leaktrace program");
    const a = r.ack || {}, b = asked.ack;
    return r.document_id === asked.doc && r.session_id === asked.session && r.issued_at === asked.at && ["alg", "key_id", "delivery_key_id", "mark_commitment", "signature"].every(f => a[f] === b[f])
      && same(unhex(r.key_id), await keyId(SIGN, key)) && PQ.ml_dsa87.verify(unhex(r.signature), body(r), key);
  }
  const aes = async (key, nonce, data, aad) => new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv: nonce, additionalData: aad}, await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]), data));
  /* HKDF-SHA-256 without salt for 32 bytes (RFC 5869). Written as its two HMAC steps, because some
     built-in versions take at most 1024 bytes of `info` and the ML-KEM ciphertext in it is longer */
  const hmac = async (key, data) => new Uint8Array(await crypto.subtle.sign("HMAC", await crypto.subtle.importKey("raw", key, {name: "HMAC", hash: "SHA-256"}, false, ["sign"]), data));
  const hkdf = async (secret, info) => hmac(await hmac(new Uint8Array(32), secret), cat(info, Uint8Array.of(1)));
  /* pqcore.unwrap, then the document itself. Both are bound to the receipt */
  async function open(keys, r, sealed) {
    if (sealed.alg !== BOX) throw new Error("the key was wrapped for another kind of key");
    const bound = body(r), ct = unhex(sealed.kem_ciphertext), info = utf8("leaktrace/keywrap/v1"), shared = PQ.ml_kem1024.decapsulate(ct, keys.box.secretKey);
    const wrapping = await hkdf(shared, cat(info, field(utf8(BOX)), field(ct)));
    let key;
    try { key = await aes(wrapping, unhex(sealed.nonce), unhex(sealed.ciphertext), cat(info, field(bound))); } catch { throw new Error("the key does not open with your keys"); }
    const data = Uint8Array.from(atob(sealed.content_b64), c => c.charCodeAt(0));
    try { return await aes(key, data.slice(0, 12), data.slice(12), bound); } catch { throw new Error("the document was changed on its way"); }
  }
  /* pqcore.wrap and unwrap for other uses (sealed.py): a 32-byte key for the holder of an ML-KEM key, bound to `where` */
  const INFO = utf8("leaktrace/keywrap/v1"), kek = (shared, ct) => hkdf(shared, cat(INFO, field(utf8(BOX)), field(ct))), sha = async b => new Uint8Array(await crypto.subtle.digest("SHA-384", b));
  const seal_ = async (key, data, aad) => { const nonce = random(12); return cat(nonce, new Uint8Array(await crypto.subtle.encrypt({name: "AES-GCM", iv: nonce, additionalData: aad}, await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]), data))); };
  async function wrap(to, key, where) { const {cipherText, sharedSecret} = PQ.ml_kem1024.encapsulate(to), s = await seal_(await kek(sharedSecret, cipherText), key, cat(INFO, field(where))); return {alg: BOX, kem_ciphertext: hex(cipherText), nonce: hex(s.slice(0, 12)), ciphertext: hex(s.slice(12))}; }
  async function unwrap(keys, w, where) { if (w.alg !== BOX) throw new Error("the key was wrapped for another kind of key"); const ct = unhex(w.kem_ciphertext);
    try { return await aes(await kek(PQ.ml_kem1024.decapsulate(ct, keys.box.secretKey), ct), unhex(w.nonce), unhex(w.ciphertext), cat(INFO, field(where))); } catch { throw new Error("the key does not open with your keys"); } }
  const from64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0)), to64 = u => { let s = ""; for (let i = 0; i < u.length; i += 32768) s += String.fromCharCode(...u.subarray(i, i + 32768)); return btoa(s); };
  /* sealed.join: the server's half and a witness's half make the key to a sealed document */
  async function join(keys, r, data, halves) {
    const d = JSON.parse(new TextDecoder().decode(data)), mine = unhex(d.half), sealed = from64(d.content_b64), aad = cat(utf8("leaktrace/sealed/v1"), utf8(r.document_id));
    for (const w of halves) try { const theirs = await unwrap(keys, w, body(r)); if (theirs.length === mine.length) return await aes(mine.map((x, i) => x ^ theirs[i]), sealed.slice(0, 12), sealed.slice(12), aad); } catch { /* another witness's half may be right */ }
    throw new Error("the halves do not open this document");
  }
  /* sealed.seal_mail and open_mail */
  const about = sender => cat(utf8("leaktrace/sealed/v1/mail"), field(sender));
  async function signedPart(sender, data, all) {
    const parts = []; for (const id of Object.keys(all).sort()) { const w = all[id]; parts.push(field(unhex(id)), await sha(cat(utf8(w.alg), new Uint8Array(1), unhex(w.kem_ciphertext), unhex(w.nonce), unhex(w.ciphertext)))); }
    return cat(about(sender), await sha(data), ...parts);
  }
  async function sealMail(keys, boxes, message) {
    const key = random(32), data = await seal_(key, utf8(JSON.stringify(message)), about(keys.id)); if (data.length > 22 * 1048576) throw new Error("too large to seal: a sealed message carries about 16 MB of files");
    const where = cat(about(keys.id), await sha(data)), all = {};
    for (const b of [keys.box.publicKey, ...boxes]) all[hex(await keyId(BOX, b))] = await wrap(b, key, where);
    return {content_b64: to64(data), from: hex(keys.id), keys: all, signature: hex(PQ.ml_dsa87.sign(await signedPart(keys.id, data, all), keys.sign.secretKey))};
  }
  async function openMail(keys, sent, sender) {
    const data = from64(sent.content_b64), id = await keyId(SIGN, sender);
    if (hex(id) !== sent.from || !PQ.ml_dsa87.verify(unhex(sent.signature), await signedPart(id, data, sent.keys), sender)) throw new Error("this message is not signed by the person it seems to come from");
    const mine = sent.keys[hex(keys.boxId)]; if (!mine) throw new Error("this message was not sealed for the keys in this browser");
    return JSON.parse(new TextDecoder().decode(await aes(await unwrap(keys, mine, cat(about(id), await sha(data))), data.slice(0, 12), data.slice(12), about(id))));
  }
  return {join, sealMail, openMail, make, from, lock, unlock, enrolment, acknowledge, body, genuine, open, keyId, hex, unhex, utf8, random, SIGN, BOX};
})();
