# Client-side embedding protocol: reading notes and requirement check

Started 21 Dec 2026 (nightly research run). Queue task: "Choose the client-side embedding protocol (read Bianchi–Piva 2014, Bianchi–Piva–Shullani 2015, Charpentier 2011 in full) and show its release transcript keeps the fingerprint hidden after the legacy public-key break." **Status: in progress.** Two of the three papers have been read; no protocol is chosen yet, and nothing below is a proof.

Written by the drafting session; an in-project AI reading, not an outside review.

## Requirement (paper §II, "Everlasting hiding")

After epoch τ the adversary can break the legacy public-key primitives (factoring, discrete log). Anyone who kept the release transcript must still learn nothing useful about recipient R's codeword, otherwise the transcript can be decrypted after τ and R framed with a forged copy.

## What was read

| Work | How far read | Source opened |
|---|---|---|
| Bianchi, Piva, "TTP-Free Asymmetric Fingerprinting Based on Client Side Embedding", IEEE TIFS 9(10):1557–1568, 2014, doi 10.1109/TIFS.2014.2340581 | Sections I–IV, V.A (security) and V.B (scalability) read in full; V.C (experiments) read to the end of the CSSE set-up and first results; the attack-result figures and the conclusion were garbled by PDF extraction and are not read | Author copy, iris.polito.it (OpenAlex green OA), via Firecrawl |
| Charpentier, Fontaine, Furon, Cox, "An Asymmetric Fingerprinting Scheme Based on Tardos Codes", Information Hiding 2011, LNCS, doi 10.1007/978-3-642-24178-9_4 | Read in full (sections 1–6; reference list not checked) | Author copy, HAL inria-00581156v2, via Firecrawl |
| Bianchi, Piva, Shullani, "Anticollusion Solutions for Asymmetric Fingerprinting Protocols Based on Client Side Embedding", EURASIP JIS 2015:6, doi 10.1186/s13635-015-0023-y | **Not read yet** (gold OA at the publisher, reachable) | — |
| Rial, Deng, Bianchi, Piva, Preneel, "A provably secure anonymous buyer–seller watermarking protocol", IEEE TIFS 5(4), 2010 (ref. [10] in Bianchi–Piva 2014) | **Not read**; Bianchi–Piva 2014 relies on it for the encrypted fingerprint and the proof of identity | — |

## Bianchi–Piva 2014: what protects the fingerprint

- Distribution: one LUT-encrypted copy of the content for everyone; each client gets a personal decryption LUT D_k = −E + G·m_k, where m_k is the antipodal encoding of the client's binary fingerprint b_k (§III-A, eqs. 8–11).
- The server never sees D_k in the clear: it receives ⟦b_k⟧ under the **client's Paillier key** from a buyer–seller protocol (ref. [10]) and computes ⟦D_k⟧ homomorphically (eq. 10); the client decrypts.
- The non-framing argument is stated in one sentence (§V.A): "the Server only sees encrypted versions of the Client's fingerprint and decryption LUT."
- The server knows E and the encoding matrix G (G may be kept secret as a watermarking key, §V.A).

**Consequence for LeakTrace (reasoning, not from the paper):** the server's view of the release contains ⟦b_k⟧ and ⟦D_k⟧ under Paillier. Paillier's semantic security rests on the decisional composite residuosity assumption, and factoring the modulus breaks it; Shor's algorithm factors. After τ, a distributor that kept the transcript decrypts ⟦D_k⟧, and because it knows E it obtains G·m_k and hence b_k. It can then embed b_k into a copy and frame the client. **As published, the scheme does not meet the everlasting-hiding requirement.** This is our inference from the protocol structure; the paper does not discuss post-quantum adversaries.

## Charpentier et al. 2011: what protects the codeword

- Phase 1 (§3.2): the provider quantises each Tardos bias p_i = L_i/N, builds lists of committed objects (symbol ‖ ref) and publishes them in a **write-once (WORM) directory** before buyers draw codewords; buyers pick one object per position by oblivious transfer, or by a commutative-encryption scheme (CES) with a per-buyer permutation.
- Phase 2 (§3.3): the provider learns a "halfword" (m_h of the m positions) by a second OT; the rest stays unknown to the provider.
- Accusation (§4.4): a judge recomputes halfscores, then obtains the keys to all committed lists (hence the true p) and asks the suspect for the keys R_{j,i} to open the full codeword. A trusted judge is still needed (§6).
- Server-side embedding variant (§4.3) uses Paillier, like Bianchi–Piva.
- The authors state that semantic security is not available for the commutative-encryption or two-lock schemes they considered; the cited two-lock instances rest on discrete log or RSA, and one knapsack-based instance is broken (§4.1).

**Consequence for LeakTrace (reasoning):** the codeword is hidden from the provider by OT / CES built on discrete log or RSA (and Paillier for server-side embedding). The provider keeps U_{k(j,i),i} and S_j in its log (§3.2). After τ, breaking the commutative encryption (or the OT) with a quantum computer reveals which object each buyer picked, hence the full codeword. **As published, this scheme does not meet the requirement either.** The commitment scheme for the WORM lists is not specified, so its binding and hiding assumptions are unknown.

## Prior art to credit (integrity)

Charpentier et al. already **commit the material that fixes p in a write-once public directory before any codeword is generated**, so that "the same secret vector will be used during the accusation process" (§4.1), and a judge recomputes the scores from it (§4.4). LeakTrace's "pre-committed accusation" must credit this. What LeakTrace adds, if anything, is (a) the commitment lives in a witnessed transparency log whose timeline is renewed before τ, and (b) the threshold Z and parameters are committed too; whether (b) is new has not been checked. The paper text was updated on 21 Dec 2026 to cite Charpentier et al. for the pre-commitment idea.

## Candidate directions (not chosen; each needs a written argument)

1. **Bianchi–Piva CSSE with a lattice-based additively homomorphic scheme** (e.g. an RLWE scheme of the BFV/BGV family) in place of Paillier. Hiding then rests on RLWE, which the bounded-compromise model assumes survives τ. This is computational, not everlasting: it only moves the assumption. The buyer–seller sub-protocol (ref. [10]) and its proof of identity must be rebuilt on the same assumption.
2. **Information-theoretic hiding of the transcript**: the client's contribution to D_k is masked so that the server's view is independent of b_k (e.g. statistically hiding commitments plus a one-time-pad-style mask), with the client proving consistency only through hash-based or statistically hiding tools. Feasibility unknown.
3. **Charpentier-style Tardos generation with post-quantum OT** (lattice- or code-based OT) and hash-based commitments for the WORM lists. Again computational under post-quantum assumptions.

Each direction must also keep the codeword hidden from the distributor at release (option (ii)) and let the judge open only the needed codewords (queue: accusation-time opening).

## Next steps

1. Read Bianchi–Piva–Shullani 2015 in full (anticollusion with client-side embedding; reachable).
2. Read Rial et al. 2010 (ref. [10]) at least for the registration, encrypted-fingerprint and proof-of-identity steps.
3. Pick one direction and write the hiding argument for the release transcript; until then the paper keeps its \PENDING marker.
