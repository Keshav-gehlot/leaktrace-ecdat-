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

A malicious distributor is why the watermark must be embedded on the client side and why the release transcript must keep hiding the fingerprint after τ (docs/paper/EMBEDDING_PROTOCOL.md; protocol not chosen).

## Witness quorum
Each accepted head needs k of n cosignatures, with **2k − n > f**, so any two accepted heads share an honest witness. That helps only if honest witnesses keep to four rules:

| Rule | In the code |
|---|---|
| Cosign only after checking consistency with the last head | yes, `witness.Witness.cosign` |
| Never cosign two roots for one size | yes, refused and kept as evidence |
| Keep every head signed | partly: `leaktrace cosign` keeps the last head only |
| Gossip heads between witnesses | not built |

`witness.quorum_ok(n, k, f)` checks the inequality. With f = 1: n = 3 needs k = 3; n = 4 needs k = 3; n = 5 needs k = 4.

**Note for Keshav:** the Review 1 demo uses n = 3, k = 2. By this rule it tolerates f = 0 Byzantine witnesses (2·2 − 3 = 1, not greater than 1). It shows an *offline* witness, not a dishonest one, and should be described that way.

## Evidence after τ
The verifier accepts old evidence only through hashes: receipt → log leaf → tree head → anchor chain → a pin its holder has kept since before τ (`anchor.check_anchored`). Extra assumptions: the verifier gets pins from the holders directly, fewer than `need` of them are dishonest, and their clocks are right to within the margin before τ. Nothing made after τ can be repaired by re-signing.

## Accusations
Bias vector and threshold are fixed in the log before release (`accusation.py`). Attribution is statistical: the answer is "guilty" or "inconclusive" under a stated model, never proof that a person acted. Which parameters give which false-accusation rate is **not measured**.

## Out of scope
A compromised recipient device; an operator who withholds entries (delays evidence, cannot fork it); watermark robustness; reading encrypted chats or personal mail.

## Open
Embedding protocol; opening protocol (who holds the codeword opening, what happens on refusal); game-based proof and its review by an applied cryptographer; gossip, availability and recovery of witnesses.
