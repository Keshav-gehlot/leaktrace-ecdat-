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
| Gossip heads between witnesses | not built |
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

## Key requests in the browser
The person's keys are made in the browser and stored there under a passphrase; the server gets the public parts only. The key is released by the gate, after k witnesses cosigned a log head that covers the signed receipt. Three limits:
- **The page itself comes from the server.** A dishonest server could send a page that takes the keys or signs something else, and a visitor would not notice. Against a dishonest distributor only a program from another source counts (`leaktrace open --keys`), and enrolment outside its control is still needed. So a browser signature alone must not be treated as evidence in the model of Part A.
- The signing library (`@noble/post-quantum` 0.8.1) states that it has not been independently audited. It is checked against the NIST vectors in the tests.
- The administrator can release a document directly at any time. That is logged, but does not wait for witnesses.

## Time limits and groups
The server's clock decides when a share ends. A limit stops new openings; it cannot take back a saved copy, and whoever runs the server can change the clock or the share. Each change of a share is a log entry.

## Connected work accounts
The server holds a permission to read these accounts, encrypted with its master key. Whoever takes both the database and the key folder can read them until the permission is revoked; Google's permission covers all mail and Drive files, not only what LeakTrace opens. A person who wants to leak can use an account that is not connected, disconnect it first, or change the text: "nothing found" is not proof. A mailing list at the organisation's own domain counts as inside, even if outsiders are on it. Messages and files are hostile input and are opened in the separate process described above.

## Out of scope
A compromised recipient device; an operator who withholds entries (delays evidence, cannot fork it); watermark robustness; reading encrypted chats or personal mail.

## Dealers (only if embedding direction 5 is adopted)
S dealers each draw one segment of every codeword; at most f of them work with the distributor or with leakers. Naming somebody needs more than f segments, and tracing c0 leakers needs S ≥ (c0 + 1)·f + 1. Dealers reach recipients over pre-shared symmetric keys, because an ML-KEM channel recorded today would open after a break. This f is separate from the witnesses' f, even if the same organisations play both parts.

## Internal mail
Mail is encrypted in the database with a key the server holds. The server's operator can therefore read it, and must be able to compare files with protected documents before delivery. Whoever has a person's password or device can read that person's mail.

## The letter mark (research prototype, not in the product)
One recipient alone can remove it by taking the character spacing out of the file, by retyping or by text recognition. The answer is then "inconclusive" for everybody. Leaving the mark in while changing who it names needs the codeword of an honest dealer's segment (docs/paper/EMBEDDING_PROTOCOL.md; argued, not proved).

## Open
Embedding protocol; opening protocol (who holds the codeword opening, what happens on refusal: with dealers, a dealer can open its segment without the recipient); game-based proof and its review by an applied cryptographer; gossip, availability and recovery of witnesses.
