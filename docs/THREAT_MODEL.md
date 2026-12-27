# Threat model: bounded compromise (draft)

Status: **draft, 22 Dec 2026, not reviewed by a cryptographer.** It collects in one place what the paper (Section "Model"), docs/NOVELTY.md §5 (W1–W5) and Keshav's decisions of 4 and 20 Dec 2026 already say, and marks what the code enforces today. It adds no new claim. The proof is still open.

## Parties
Distributor D, recipients R1…RN, log operator, n witnesses, a verifier (judge).

## Time and what breaks
- **Before epoch τ:** every primitive in use is secure.
- **After τ:** the adversary can sign with every *legacy* key: classical ECDSA/RSA, and in the second variant ML-DSA-87 too. Witness and distributor keys are legacy keys, so their signatures prove nothing after τ.
- **Assumed to hold throughout:** SHA-384 (and SHA3-384 in renewal) collision resistance, and SLH-DSA-SHA2-256s.
- This is not a claim of security against arbitrary compromise.

## Who may be corrupted
| Party | Before τ | After τ |
|---|---|---|
| Distributor | yes, from the start | yes |
| Log operator | yes | yes |
| Witnesses | at most f of n | their keys are forgeable; only what they *hold* from before τ counts |
| Recipients | up to the coalition bound c0 | same |
| Verifier | honest | honest |

A malicious distributor is why the watermark must be embedded on the client side and why the release transcript must keep hiding the fingerprint after τ (docs/paper/EMBEDDING_PROTOCOL.md; protocol not chosen; direction 5 there is a written candidate).

## Witness quorum
Each accepted head needs k of n cosignatures, with **2k − n > f**, so any two accepted heads share an honest witness. That helps only if honest witnesses keep to four rules:

| Rule | In the code |
|---|---|
| Cosign only after checking consistency with the last head | yes, `witness.Witness.cosign` |
| Never cosign two roots for one size | yes, refused and kept as evidence |
| Keep every head signed | partly: `leaktrace cosign` keeps the last head only |
| Compare heads between witnesses | `leaktrace cosign --share PLACE --compare PLACE`; two states that do not fit are kept as proof, and the witness stops. It works only if the server cannot keep the notes from arriving |
| Keep signing, so that nobody waits | `leaktrace cosign --every SECONDS`; it stops for good when the log shrank or forked |

`witness.quorum_ok(n, k, f)` checks the inequality. With f = 1: n = 3 needs k = 3; n = 4 needs k = 3; n = 5 needs k = 4.

**Note for Keshav:** the Review 1 demo uses n = 3, k = 2. By this rule it tolerates f = 0 Byzantine witnesses (2·2 − 3 = 1, not greater than 1). It shows an *offline* witness, not a dishonest one, and should be described that way.

## Evidence after τ
The verifier accepts old evidence only through hashes: receipt → log leaf → tree head → anchor chain → a pin its holder has kept since before τ (`anchor.check_anchored`). The server can hand its chain to stores of other companies (`pins.py`: Cloudflare D1, MongoDB); such a store is an independent holder only if somebody other than the server's administrator owns the account, and a verifier must read the pins there, not from the server. Extra assumptions: the verifier gets pins from the holders directly, fewer than `need` of them are dishonest, and their clocks are right to within the margin before τ. Nothing made after τ can be repaired by re-signing.

## Accusations
Bias vector and threshold are fixed in the log before release (`accusation.py`). An accusation also needs a receipt that the recipient signed with a key enrolled outside the distributor's control, and codeword segments that match what the recipient signed. Receipts for direct opens in the browser carry no recipient signature and cannot be used to accuse. Receipts from key requests carry one, with the limits under "Key requests in the browser". Attribution is statistical: the answer is "guilty" or "inconclusive" under a stated model, never proof that a person acted. The chance of naming an innocent recipient is bounded, not measured: `accusation.false_accusation_bound` computes an upper bound from the committed parameters, and `judge` refuses parameters above the agreed rate. It assumes the leaked copy was made without knowledge of that recipient's codeword.

## Fingerprints on devices
Fingerprints hold no text, but whoever has them can test guesses. The pairs that recognise a changed table are the stronger case: on the test table, knowing a customer confirmed the quantity in the same row in 20 of 20 rows. A device therefore gets pairs only for documents its person may open or was given (`Central.prints`). The text fingerprints, which every device gets, confirm a value next to a known one more weakly (13 of 41 rows). Do not register a document whose single values must stay secret even from staff who already know the rest of the row.

## Public web pages
Everything fetched is hostile input. Only https addresses are read, and the connection is dropped before a request is sent when it leads into a private network, also after a redirect or a changed name; behind a proxy only the name can be checked. Answers are limited in size and time, and files are opened in a process of their own that is ended when it hangs. That process has the server's rights: it protects against a crash or full memory, not against a flaw in a reader that runs foreign code. A site can show LeakTrace another page than it shows people, so "no copy found" is not proof that there is none.

**Proofs for a removal request** (`takedown.py`, `notice.py`). Whoever gets one learns how many fingerprints the document has and which of them stand on the page. The others stay hidden by secret salts (HMAC-SHA-384 under the server's master key), and their order follows the salts, so it tells nothing. Two proofs for the same document can be linked with each other through the entry in the log. Against a dishonest sender: the date is that of the witnesses the site knows, not the sender's; a document full of other people's texts is refused above 200,000 fingerprints; a sender who registers a public text can still "prove" it, because the proof says nothing about ownership. The site needs keys of witnesses it trusts; the ones inside the file are only the sender's word.

## Key requests in the browser
The person's keys are made in the browser and stored there under a passphrase; the server gets the public parts only. The key is released by the gate, after k witnesses cosigned a log head that covers the signed receipt. Three limits:
- **The page itself comes from the server.** A dishonest server could send a page that takes the keys or signs something else, and a visitor would not notice. Against a dishonest distributor only a program from another source counts (`leaktrace open --keys`), and enrolment outside its control is still needed. So a browser signature alone must not be treated as evidence in the model of Part A.
- The signing library (`@noble/post-quantum` 0.8.1) states that it has not been independently audited. It is checked against the NIST vectors in the tests.
- The administrator can release a document directly at any time. That is logged, but does not wait for witnesses.

## Time limits and groups
The server's clock decides when a share ends. A limit stops new openings; it cannot take back a saved copy, and whoever runs the server can change the clock or the share. Each change of a share is a log entry.

## Connected work accounts
The server holds a permission to read these accounts, encrypted with its master key. Whoever takes both the database and the key folder can read them until the permission is revoked; Google's permission covers all mail and Drive files, not only what LeakTrace opens. A person who wants to leak can use an account that is not connected, disconnect it first, or change the text: "nothing found" is not proof. A mailing list at the organisation's own domain counts as inside, even if outsiders are on it. Messages and files are hostile input and are opened in the separate process described above.

## Whoever has the database's password
They cannot change evidence, names, roles, rights, groups, keys or settings unnoticed. Every row carries a mark made with a key that is not in the database, the log carries a digest of each table, and a second entry says whom each copy went to (`records.py`). The server does not act on a row without a fitting mark, and reports it. `scripts/dba_check.py` tries 24 such changes on every push.

What is left: they can read what is not encrypted, delete everything, or go back to an older copy. Going back is noticed only by a witness or an outside pin. The marks are the server's own check: against whoever has the server's keys they prove nothing. The watch list of public pages, open key requests and the tables of the experimental personal copies carry no marks. More: [architecture](architecture/2_SYSTEM_ARCHITECTURE.md#4-who-decides-whether-evidence-is-genuine).

## Looking only
A document shared for looking leaves the server as pictures only. That stops a file from staying behind, not a photo of the screen. The name on the page
is a deterrent and no evidence: a picture can be cut or made up.

Each page also carries a code, HMAC-SHA-384 of the log index of that look, cut to 12 letters. Without the server's key nobody can compute the code of
somebody else's look, but whoever has seen a page can copy its code onto another picture, and the server's operator can compute every code. So a
code found in a photo is a lead. The chance that a text fits one of the codes given out by accident is computed for each text and kept below 1 in
10,000. The desktop app on Windows and the Android app ask the system to keep the window out of screenshots; that is a request to the system, not a protection
against its owner, and a camera is not stopped at all.

## Links for people without an account
Whoever has a link can send files to the server. They are hostile input: size, number and rate are limited, they wait encrypted, and they are opened later in the separate
process described above. The page never says whether something matched, so a link is no tool for testing guesses. It is served on a port of its own that knows no other
page. The secret stands behind the `#` of the address, which browsers do not send to servers. What is handed in this way can be made up, like every tip.

## Updates
Whoever can push to `main` of the repository, or holds the update key, decides what runs on every device. That is stronger than being the server's
administrator. A LeakTrace server, GitHub's file store or the network cannot slip in a program: devices check the SLH-DSA signature with the key their installer
brought along, and take only higher version numbers. On Android the system checks the signer instead. A stolen key cannot be called back; only installing by hand helps then.

## Sealed documents and mail
- **Document:** the key is split between server and witnesses, and one witness is enough to answer. So the server and one dishonest witness together can open it. More witnesses make it
  more available, not safer.
- The witness checks signature, log, cosigned head and inclusion proof itself, with the log key it pinned. It cannot know whether the person exists: a dishonest server can invent
  one, but the signed release then stands in the log that the witness keeps.
- The server keeps the fingerprints, so it can test a guess at a passage. It has never seen the text, if the owner used the command line.
- **Mail:** who, when and how much stay visible. A key is trusted at first use, and a changed one is refused or warned about. A dishonest server could hand out a wrong key the first time; people who
  need more compare keys another way.
- The browser's pages come from the server (see "Key requests in the browser"). The command line and the apps do not have that weakness, as far as the program itself
  came from somewhere else than that server. They remember the witnesses' and other people's keys at first use and refuse a changed one.
- **Sealed only:** the switch makes the server refuse new unsealed documents and mail. It binds an honest server. A dishonest one can ignore it, but it cannot
  unseal what an owner sealed.
- Leaks through sealed mail are not noticed on delivery. That is the price, and the notice says so.

## The apps check the server (`watch.py`)
- At first contact a device notes the log's and the witnesses' keys. After that it accepts a state of the log only if the noted key signed it and it continues the one before, and it
  looks up every receipt it got. A mismatch is kept as evidence and stops opening until the person settles it.
- **Not covered:** a server that lies from the first contact, unless the person compares the keys another way; a server that shows this device one log and the witnesses another (the witnesses'
  notes and the outside pins are for that); a restored old backup looks the same as an attack. Trusting the server again is the person's decision, and a person can be talked into it.
- **Keys:** on a phone they are encrypted with a key that Android's key store does not give out; whether that is separate hardware depends on the phone. On Windows they are locked to the
  signed-in account, elsewhere they are files only the person can read. While the app uses them they are in its memory: a compromised device is out of scope.
- **Backup:** PBKDF2-HMAC-SHA-512 with 600,000 rounds and AES-256-GCM. Whoever has the file can try passphrases without asking anybody, so the passphrase decides.
- **Phone:** ML-DSA and ML-KEM come from Bouncy Castle 1.83, checked against NIST's test vectors in CI. Nobody measured side channels there.
- **Notifications** name nobody and no document, because a locked screen shows them too.

## Out of scope
A compromised recipient device; an operator who withholds entries (delays evidence, cannot fork it); watermark robustness; reading encrypted chats or personal mail.

## Dealers (only if embedding direction 5 is adopted)
S dealers each draw one segment of every codeword; at most f of them work with the distributor or with leakers. Naming somebody needs more than f segments, and tracing c0 leakers needs S ≥ (c0 + 1)·f + 1. Dealers reach recipients over pre-shared symmetric keys, because an ML-KEM channel recorded today would open after a break. This f is separate from the witnesses' f, even if the same organisations play both parts.

## Internal mail
Mail is encrypted in the database with a key the server holds. The server's operator can therefore read it, and must be able to compare files with protected documents before delivery. Whoever has a person's password or device can read that person's mail.

## Personal copies (experimental, off by default)
The candidate of direction 5 with a mark made of words and the witnesses as dealers. Differences to the paper's model:
- A witness's draw reaches the person through the server, encrypted with ML-KEM. It stays hidden only as long as ML-KEM holds, so forward non-frameability is **not** claimed for it.
- With one witness who draws, the server and that witness together can name an innocent person. Several (`dealers`) are possible, but each needs at least 32 places.
- The bound of 0.001 covers a server that acts alone and compares any number of files. The witness numbers each one in the log before it answers, so an outsider can count them (docs/COUNTED_COMPARISONS.md). A witness that works with the server can compare without a number. Its counting is proven and machine-checked (`proofs/`); the steps around it are argued by hand and nobody outside the project has reviewed either (docs/PERSONAL_COPIES_PROOF.md).
- The witness must keep its memory. One that is set back to an old copy of its state would compare draws again that the server already knows something about, and give a number twice. Two signed looks with one number are evidence of that.
- One person removes the mark by rewriting or by swapping the wordings. The answer is then "no fit".
- People who compare their copies and mix them are always found if they mix whole copies: two from 111 places on, three from 379; one of two alone in 995 of 1,000 cases from 160. Below that, with other changes on top, or with four people, they may get away.
- A report about several people names only people who each explain places that the others cannot. That keeps innocent people out, also if the accuser works with one of the recipients, except in 1 of 1,000 documents. Documents set up before 26 December 2026 keep their older rule, under which an innocent person can stand beside a leaker. The report rests on the witness's signature, because the draws stay closed.
- The owner must keep only places where both wordings mean the same. A program cannot see that a contract changed its meaning.

## The letter mark (research prototype, not in the product)
One recipient alone can remove it by taking the character spacing out of the file, by retyping or by text recognition. The answer is then "inconclusive" for everybody. Leaving the mark in while changing who it names needs the codeword of an honest dealer's segment (docs/paper/EMBEDDING_PROTOCOL.md; argued, not proved).

## Open
Embedding protocol; opening protocol (who holds the codeword opening, what happens on refusal: with dealers, a dealer can open its segment without the recipient); game-based proof and its review by an applied cryptographer; availability and recovery of witnesses.
