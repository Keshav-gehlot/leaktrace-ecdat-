# Client-side embedding protocol: reading notes and requirement check

Started 21 Dec 2026 (nightly research run). Queue task: "Choose the client-side embedding protocol (read Bianchi–Piva 2014, Bianchi–Piva–Shullani 2015, Charpentier 2011 in full) and show its release transcript keeps the fingerprint hidden after the legacy public-key break." **Status: in progress.** All three named papers have been read (Bianchi–Piva–Shullani 2015 on 21 Dec 2026, second session); Rial et al. 2010 is not reachable openly. No protocol is chosen yet, and nothing below is a proof. **22 Dec 2026:** direction 5 (dealers) is written out below and prototyped in `src/leaktrace/embedding.py`. It is a candidate for Keshav and a cryptographer to accept or reject, not a decision.

Written by the drafting session; an in-project AI reading, not an outside review.

## Requirement (paper §II, "Everlasting hiding")

After epoch τ the adversary can break the legacy public-key primitives (factoring, discrete log). Anyone who kept the release transcript must still learn nothing useful about recipient R's codeword, otherwise the transcript can be decrypted after τ and R framed with a forged copy.

## What was read

| Work | How far read | Source opened |
|---|---|---|
| Bianchi, Piva, "TTP-Free Asymmetric Fingerprinting Based on Client Side Embedding", IEEE TIFS 9(10):1557–1568, 2014, doi 10.1109/TIFS.2014.2340581 | Sections I–IV, V.A (security) and V.B (scalability) read in full; V.C (experiments) read to the end of the CSSE set-up and first results; the attack-result figures and the conclusion were garbled by PDF extraction and are not read | Author copy, iris.polito.it (OpenAlex green OA), via Firecrawl |
| Charpentier, Fontaine, Furon, Cox, "An Asymmetric Fingerprinting Scheme Based on Tardos Codes", Information Hiding 2011, LNCS, doi 10.1007/978-3-642-24178-9_4 | Read in full (sections 1–6; reference list not checked) | Author copy, HAL inria-00581156v2, via Firecrawl |
| Bianchi, Piva, Shullani, "Anticollusion Solutions for Asymmetric Fingerprinting Protocols Based on Client Side Embedding", EURASIP JIS 2015:6, doi 10.1186/s13635-015-0023-y | Sections 1–3 and 6 read in full; sections 4–5 (performance analysis, experiments) skimmed for any cryptographic statement (none beyond the set-up); figures not read | Publisher page (gold OA), link.springer.com, via Firecrawl |
| Rial, Deng, Bianchi, Piva, Preneel, "A provably secure anonymous buyer–seller watermarking protocol", IEEE TIFS 5(4):920–931, 2010, doi 10.1109/TIFS.2010.2072830 (ref. [10] in Bianchi–Piva 2014, ref. [6] in Bianchi–Piva–Shullani 2015) | **Abstract only.** It gives an ideal-world/real-world security definition for buyer–seller watermarking, proves an anonymous protocol meets it, and implements it; the abstract names no assumptions. OpenAlex: closed access, no repository full text (the PORTO@Iris and FLORE records are metadata only). **Blocked: needs Keshav** to download it through SRM's IEEE Xplore access | OpenAlex API |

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

## Bianchi–Piva–Shullani 2015: what protects the fingerprint

- The paper adds collusion resistance to Bianchi–Piva 2014, not new cryptography. Two variants: (a) **random LUTs**, a client-owned random L-bit fingerprint b_k, randomised by a server sequence r_k and projected by a different server-generated matrix G_k per client, D_k = −E + G_k m_k (§3.2, eq. 13); (b) **Tardos codes** projected by a partial random circulant matrix so that L ≈ 10^6-bit codes fit (§3.3, eqs. 20–22).
- How the fingerprint stays hidden is inherited unchanged: b_k "is encrypted with the client's public key using an additively homomorphic cryptosystem and sent to the server, together with a proper commitment linking the identity of the client to the encrypted fingerprint" (§2.2, citing [5] Deng et al. 2009 and [6] Rial et al. 2010), and D_k is computed in the encrypted domain (§2.2, §3.3 via an encrypted-domain FFT).
- For Tardos codes the authors *assume* a secure asymmetric distribution (e.g. Charpentier et al.) and state that a strategy for embedding a long Tardos code securely in a LUT "has to be designed" (§3.3).
- Accusation (§3.4): random LUTs need a secure Hamming-distance protocol (Jarrous–Pinkas 2009); Tardos needs a **trusted judge** who is given both the server's secret p and the client's codeword bits. The paper names this trade-off itself: onerous protocols in one case, a trusted third party in the other.
- Scaling (§3.4, eq. 37): a **server-specific watermark** SW_k is added to D_k only to shortlist suspects; since the server knows it, the authors state it cannot serve as proof in a dispute. This matches LeakTrace's rule that `testmark.py` and device findings are never evidence.
- The conclusion recommends the random-LUT variant (better detection, much shorter fingerprint) over binary Tardos codes.

**Consequence for LeakTrace (reasoning, not from the paper):** the server's view again contains the client-encrypted fingerprint and the encrypted D_k. In the random-LUT variant the server also keeps G_k and r_k; after τ, decrypting ⟦D_k⟧ and adding E gives G_k m_k, and if G_k has full column rank (L ≤ T, the paper's setting) m_k follows, and b_k = ((m_k/σ_W + 1)/2) ⊕ r_k from eq. 4 of §2.2. **As published, this scheme does not meet the everlasting-hiding requirement either**, for the same reason as Bianchi–Piva 2014. It does settle one design input: if LeakTrace builds on client-side LUT embedding, the random-LUT variant is the stronger starting point, and pre-committed accusation (Tardos p in the log) only applies if the Tardos variant is chosen.

**Open question for Rial et al. 2010 (to check once read, not a claim about the paper):** if the commitment that links identity to fingerprint is perfectly hiding but only computationally binding (Pedersen-style, discrete log), it fails the other way after τ: the transcript reveals nothing, but a party who can solve discrete log can open the commitment to a different fingerprint. LeakTrace needs that link to be binding under hash collision resistance.

## Prior art to credit (integrity)

Charpentier et al. already **commit the material that fixes p in a write-once public directory before any codeword is generated**, so that "the same secret vector will be used during the accusation process" (§4.1), and a judge recomputes the scores from it (§4.4). LeakTrace's "pre-committed accusation" must credit this. What LeakTrace adds, if anything, is (a) the commitment lives in a witnessed transparency log whose timeline is renewed before τ, and (b) the threshold Z and parameters are committed too; whether (b) is new has not been checked. The paper text was updated on 21 Dec 2026 to cite Charpentier et al. for the pre-commitment idea.

## Candidate directions (not chosen; each needs a written argument)

1. **Bianchi–Piva CSSE with a lattice-based additively homomorphic scheme** (e.g. an RLWE scheme of the BFV/BGV family) in place of Paillier. Hiding then rests on RLWE, which the bounded-compromise model assumes survives τ. This is computational, not everlasting: it only moves the assumption. The buyer–seller sub-protocol (ref. [10]) and its proof of identity must be rebuilt on the same assumption.
2. **Information-theoretic hiding of the transcript**: the client's contribution to D_k is masked so that the server's view is independent of b_k (e.g. statistically hiding commitments plus a one-time-pad-style mask), with the client proving consistency only through hash-based or statistically hiding tools. Feasibility unknown.
3. **Charpentier-style Tardos generation with post-quantum OT** (lattice- or code-based OT) and hash-based commitments for the WORM lists. Again computational under post-quantum assumptions.

4. **Witness-hosted linear computation (new 21 Dec 2026; reasoning only, prior art not searched).** D_k = −E + G_k m_k is linear in the server's secret E and the client's secret m_k, and LeakTrace already assumes a witness quorum at release. The server could secret-share E and the client m_k among the n witnesses (Shamir or additive); each witness computes its share of D_k locally with no interaction, and only the client reconstructs D_k. Against fewer than the threshold of witnesses this hides m_k information-theoretically, so it survives any later break, provided:
   - the channels to the witnesses do not reopen it: ML-KEM-encrypted channels kept by an adversary are exactly what a later break decrypts, so the shares would need pre-shared symmetric keys (an added AES-256 or one-time-pad assumption) or another hiding channel;
   - the client proves m_k is well formed (each entry ±σ_W), otherwise it can submit a zero fingerprint; with honest-majority MPC that check needs one multiplication per entry (m_l² = σ_W²), possible with information-theoretic security for t < n/3 active corruptions;
   - the identity-to-fingerprint link is a hash commitment in the witnessed log (binding under collision resistance; hiding only computational or in the random-oracle model unless a statistically hiding construction is used);
   - the trust model changes: witnesses now need an honest majority for *privacy*, not only 2k − n > f for consistency (NOVELTY.md W4). That is a new assumption to state, and it must be checked against honest-majority MPC watermarking work before anything is claimed.

Each direction must also keep the codeword hidden from the distributor at release (option (ii)) and let the judge open only the needed codewords (queue: accusation-time opening).

## Direction 5: dealt oblivious transfer (new 22 Dec 2026; candidate, not adopted, not reviewed)

Simpler than direction 4: no LUT, no homomorphic encryption, no multi-party computation, no public-key step that hides the fingerprint. Code: `src/leaktrace/embedding.py`, `accusation.py`; tests: `tests/test_embedding.py`, `tests/test_accusation.py`.

### Parties and assumptions
- Distributor D: may be malicious from the start. Recipients: up to c₀ collude. S dealers, one per codeword segment: at most f of them work with D or with the leakers. A witness can also be a dealer.
- Survives τ: SHA-384 (collision resistance, and hiding of a commitment with a 32-byte random salt, argued in the random-oracle model), AES-256-GCM, one-time pads.
- **Dealers reach each recipient over a channel that does not rest on public-key encryption**: keys handed over at enrolment. If ML-KEM carried these messages, a recorded transcript would open after an ML-KEM break and show the bits.
- Each recipient has a signing key enrolled **outside D's control**. Otherwise D enrols a key of its own under somebody's name and none of the rest helps.
- The recipient's own copy has not leaked by another route. Someone who holds R's copy can always publish it.

### Protocol
| Step | Who | What |
|---|---|---|
| 1 | D | Cuts the document into m blocks, makes two marked versions of each, encrypts all 2m under separate keys K(i,0), K(i,1), and logs the hash of this one package together with SHA-384 of every key. Logs a commitment to the bias vector p, threshold Z, S and f |
| 2 | Dealer j | Checks the opened parameters against the log. For one recipient, draws the bits of segment j from p and two pads per position. Sends D both pads; sends the recipient each bit, the pad for that bit and a salt; sends both the segment commitment |
| 3 | Recipient | Checks each commitment against what it was sent, then signs the acknowledgement: document, session, time, D's key, delivery key, all segment commitments (`receipts.acknowledge`). D checks it against the dealers' commitments, countersigns and logs the receipt |
| 4 | D, after the gate | Sends every key masked with its pad. The recipient unmasks one key per position and decrypts |
| 5 | Recipient | Reports only "opened" or "failed", never which block. After a failure, start again from step 2 with fresh shares |
| 6 | Judge, after a leak | D opens p, Z and the package keys; blocks of the leaked copy are read as 0, 1 or unreadable. Dealers score privately and open only a segment that passes. "Guilty" needs more than f segments over Z (`accusation.judge`) |

This is one-out-of-two oblivious transfer from correlated randomness dealt in advance (Beaver, CRYPTO 1995, doi 10.1007/3-540-44750-4_8; Rivest's trusted initializer, unpublished manuscript 1999). The dealer picks the choice bit, so a recipient cannot pick a favourable codeword.

### Why D should not be able to frame R (argument, to be checked)
1. **What D sees about R's honest segments.** Both pads (independent of the bits), the commitment (hides the bits in the random-oracle model), the signature over it, and one bit: opened or failed. All of this stays true after every public-key scheme falls.
2. **What the one bit is worth.** D can spoil K(i,1) and learn from the answer whether R holds a 1 there. But the leaked copy D fabricates can then depend on R's bits only through that answer. There are two answers, so the chance that either copy passes is at most twice the chance for a copy fixed in advance.
3. **A copy fixed in advance** passes an honest segment with probability at most the Chernoff bound ε computed from p and Z (below). A verdict needs more than f segments, so at least one honest one.
4. **Union.** With R₀ receipts logged for the document and L copies judged, the chance that anybody innocent is ever named is at most 2·R₀·L·Σⱼεⱼ. `accusation.judge` recomputes this from the committed parameters and refuses to give a verdict above the agreed rate, so D gains nothing from a strange p or a low Z.

LIME's untrusted-sender protocol (below) warns that a sender may offer the same version twice and so know what the recipient holds. That does not help D here: the accusation is about the hidden bit, not the content, and a pair of equal versions reads as "unreadable". The key hashes stop a second opening of the same ciphertext (AES-GCM does not commit to its key).

### Bound on naming the wrong person
For an innocent codeword, position i scores +g with probability q and −ℓ with probability 1 − q, where q is the committed probability of the found symbol, g = √((1−q)/q), ℓ = √(q/(1−q)). For every t > 0:

ε ≤ exp( −tZ + Σᵢ max{0, ln E₀(i,t), ln E₁(i,t)} ), with E_y(i,t) = q·e^{tg} + (1−q)·e^{−tℓ} at found symbol y.

The maximum covers every possible leaked copy, so coalition size, mixing strategy and reading noise do not enter; the only condition is that the copy was chosen without knowledge of that codeword. This is the standard Chernoff argument used for Tardos codes. The one thing done differently here is evaluating it for the *actual* committed p at judging time instead of relying on how p was supposed to be drawn. Not claimed as new.

### Catching a leaker
[SYNTHETIC] `docs/paper/generated/accusation_synthetic.md`: with wrong accusations capped at 10⁻⁶ over 1,000 receipts and 10 judged copies, one segment of 1,024 positions caught at least one of 2 leakers in every one of 200 runs without noise and in 93 % with 10 % of symbols flipped; 3 leakers needed 2,048 (100 % and 94 %); 5 leakers at 4,096 positions gave 100 % and 65 %. Worst of five mixing strategies. Simulated symbols, no document and no decoder.

**Dealers multiply the length.** Each honest segment names some leaker, not always the same one, so S ≥ (c₀ + 1)·f + 1 is needed for one of them to pass more than f segments. For c₀ = 2 and f = 1 that is 4 segments, about 4,096 blocks. Pooling scores over segments could cut this; not worked out.

### What is wrong with it (read before choosing)
- **Capacity: enough in simulation, not measured on real devices** (22 Dec 2026, `scripts/page_capacity.py`, `docs/paper/generated/page_capacity_synthetic.md`, all [SYNTHETIC]). One full A4 page of 11 pt text; a screenshot and seven simulated harsher captures (compressed screenshot, phone photos, scanner-app filter, print and scan):
  - *Moving single letters* gives 1,403 positions a page. At 0.07 mm the worst capture misread 7.8 % of them, at 0.13 mm none. That is about half a page to one page for two leakers, 2.2 to 4.4 pages for two leakers and one dishonest dealer, 2.9 to 4.4 pages for five leakers. The most promising of the four.
  - *Thinner or bolder letters* give 4,074 positions, but look uneven to the writer of this note even at 0.07 mm (one look, not a reader test).
  - *Faint background tiles* give 3,013 to 7,268 positions, but a scanner-app filter wipes them out, and so does a printer that drops lone dots unless the tint is strong.
  - *Moving whole words* was never misread but gives only 412 positions.
  - So a leaked excerpt shorter than about half a page cannot support an accusation against two leakers, and the dishonest-dealer case needs several pages.
  - Not measured: real phones, screens and printers; whether readers notice the marks; deliberate removal. **Retyping, OCR or re-setting the text removes every one of these marks**, and one leaker can do it alone. No code length repairs that: the judge needs symbols to read.
  - The 24 to 100 bits per image quoted here earlier was the wrong comparison: it comes from picture watermarks. Text watermarks carry up to about one bit per character. Two report tests on real devices (web extracts read, not the full papers; metadata not checked in OpenAlex, which is not reachable from here): Chen et al., IET Image Processing 2025, doi 10.1049/ipr2.70025 (237 bits in 268 Chinese characters; 98.4 % read correctly after print and scan at 10 pt; 99.6 % from a phone at 10 cm falling to 88.4 % at 70 cm, 14 pt) and CoreMark, arXiv 2506.23066 (over 93 % after print and scan at 10 pt). They change the letter shapes and are candidates for the block versions here.
- **Dealers are a trust assumption.** It replaces one trusted arbiter with S dealers of which f may be bad. Kurosawa–Desmedt 1998 already uses several agents, and Magkos et al. 2001 argue that trusting such agents is unacceptable at all.
- A dealer working with D exposes its segment; one working with a leaker lets it strip the mark there. Both count towards f.
- **Refusing to open** is solved only halfway: a dealer can open a segment without the recipient, but if more than f dealers are gone or refuse, the answer is "inconclusive".
- **One accusation per codeword.** An opened segment is public. That receipt must not be judged against a later copy.
- If D logs more than one package for a document, each counts as a further judged copy in L.
- Pre-shared keys between every dealer and every recipient have to be handed out and stored.

### Closest work for direction 5 (22 Dec 2026)
| Work | Read | Relation |
|---|---|---|
| Backes, Grimm, Kate, LIME ("Data Lineage in Malicious Environments", IEEE TDSC 2015, doi 10.1109/TDSC.2015.2399296) | Long extracts of the authors' copy (protocol §4, analysis §4.4, related work); full text not read | **Very close in shape:** two watermarked versions per part, one of each sent by oblivious transfer, sender does not know which. Differences on these extracts: the OT is computational, the recipient picks the bits, there is no fingerprinting code (collusion resistance is left to the watermark), and nothing about a later break |
| Kurosawa, Desmedt, EUROCRYPT 1998; Safavi-Naini, Wang 2000 / Wang 2001 | see the table below | Unconditional non-framing with an arbiter or agents. Direction 5 is a threshold version with a committed probabilistic code |
| Magkos et al., "An Asymmetric Traceability Scheme for Copyright Protection Without Trust Assumptions", 2001 (author list and venue still to be checked) | Extracts of the abstract, introduction and one paragraph on framing | Replaces the arbiter by OT between supplier and user; framing succeeds with probability 1/2 per run |
| Charpentier et al. 2011 | in full | OT over lists committed in advance, Tardos code; computational hiding |

Search (Parallel web search, 22 Dec 2026): "unconditionally secure asymmetric fingerprinting arbiter"; "asymmetric fingerprinting oblivious transfer trusted dealer Tardos"; "commodity-based oblivious transfer buyer-seller watermarking"; "everlasting security asymmetric fingerprinting"; "Kurosawa Desmedt asymmetric traceability arbiter"; "Safavi-Naini Wang asymmetric fingerprinting arbiter unconditional"; "information-theoretic asymmetric traitor tracing framing"; "post-quantum buyer-seller watermarking protocol". Extracts only. No hit combined dealers, a probabilistic code and commitments that survive a later break. That does not show the combination is new, and a reviewer will see the parts as known.

## The mark and its opening, prototyped (22 Dec 2026; candidate, not adopted, not reviewed)

`src/leaktrace/lettermark.py` makes the two versions of a block, `src/leaktrace/opening.py` joins them with direction 5 and the committed scoring rule. Tests: `tests/test_lettermark.py`. The server does not use either. Nothing here changes the open points above; it only shows that the pieces fit together on real Word files.

**The mark.** A block is a pair of neighbouring letters inside a word. In version 0 the second letter stands 0.2 pt (0.07 mm) to the left, in version 1 as much to the right; both versions are equally wide, so lines and pages break the same way for everybody. The distributor publishes the document without those pairs (the skeleton) and both versions of each, encrypted. The recipient's device puts its own versions back in; the distributor never holds a finished copy. Only Latin, Greek and Cyrillic letters carry marks: cutting a word of a joined script (Hindi, Arabic) would change how it looks. **Hindi documents therefore cannot carry this mark.**

**The opening.**
| Step | Who | What is shown |
|---|---|---|
| 1 | Distributor | The keys of the logged package. Anybody can now read the symbols out of the leaked file (`Release.read`); keys other than the logged ones open nothing, and the log entry covers the skeleton, so the places cannot be chosen later |
| 2 | Each dealer | Scores its own segment in private (`answer`). It opens the segment only if it passes, otherwise it repeats the commitment. An innocent recipient's codeword stays closed |
| 3 | Anybody | Repeats everything from the log, the leaked file and the answers (`verdict`): "guilty" needs more passing segments than there may be dishonest dealers, otherwise "inconclusive" |

A refusal in step 2 does say one thing: this segment did not pass. That is the same single bit for every innocent recipient.

**What was tried.**
- 127 Word files (public Apache POI test files and this project's own), 176,938 places: every symbol came back from the Word file and the text was unchanged. No Microsoft Word was involved.
- [SYNTHETIC] `docs/paper/generated/lettermark_synthetic.md`: made-up documents, 10 simulated recipients, two of them leaking, read from the Word file and from LibreOffice's PDF. With 1,024 places a leaker was named in 20 of 20 documents, also when the two compared their copies and mixed or erased what differed. With 512 places that fell to 8 of 20 (mix) and 0 of 20 (erase). Nobody innocent was named in any run; the bound is what limits that, not these few runs.
- **One person who takes the character spacing out of the file names nobody**: 0 of 20. So does retyping, text recognition or copying the text elsewhere. This is the mark's main weakness, and no code length repairs it.

**Not done:** photos and prints of marked pages, whether readers notice, PowerPoint and PDF originals, channels between dealers and recipients, a dealer program, and everything a cryptographer has to say about steps 1 to 3.

## A mark made of words, and personal copies in the product (23 Dec 2026; candidate, experimental, not reviewed)

`src/leaktrace/wording.py` carries a symbol in the choice between two wordings that mean the same ("for example" / "for instance"). It survives what removes the letter mark: copied text, cleared formatting, retyping and text recognition. It carries far less: 6.5 to 10.6 suggested places per 1,000 words in the four kinds of English text tried, before the owner throws out the unsuitable ones. (Later the same day numbers, dates, percentages and more word pairs were added: 15 to 20 places per 1,000 words, `docs/PERSONAL_COPIES.md`.)

`src/leaktrace/personal.py` puts it on the server, off by default, with the witnesses as dealers. **This is not the adoption of direction 5**, which stays Keshav's decision after a review. It differs from the protocol above in ways that matter:
- Dealers reach recipients through the server with ML-KEM, not with pre-shared symmetric keys. The draw is therefore hidden only computationally, and nothing here may be called forward non-frameable.
- Usually there is one dealer. Then the server and that witness together can name an innocent person.
- Leakers who mix their copies (one dealer; updated 24 Dec 2026): two are reported together from 83 places on, one of the two alone from 160, three together from 204, each with probability at least 0.995 for every strategy under the marking assumption. A group report says that at least one of the copies was used. The counting is machine-checked in `proofs/`, the rest argued by hand; not reviewed (`docs/PERSONAL_COPIES_PROOF.md`). For four leakers nothing is promised.
- The threshold is set for a bound of 0.001 on ever naming an innocent (`accusation.whole_bound`, over at most 100 receipts and any number of compared files, which the witness numbers in the log: docs/COUNTED_COMPARISONS.md).

[SYNTHETIC recipients, real text] `docs/paper/generated/wording_synthetic.md`: 12 texts of 4,000 words, 10 simulated recipients. With the bound of 0.001 the leaker was named in 12 of 12 texts from copied text, a PDF, a retyped copy, a simulated photo and a simulated scan; in 1 of 12 when only the first half leaked, in 3 of 12 when two leakers mixed their copies, and in 0 of 12 when the leaker swapped wordings at random. Nobody innocent was named; the bound is what limits that, not these few runs.

**Not done:** real photos and prints, rewriting by a person or a language model, other languages, a check by the owner of what the swaps do to a legal text, and everything a cryptographer has to say.

## Prior-art search for direction 4 (21 Dec 2026)

Question: has anyone computed a recipient's fingerprinted copy or decryption key jointly among several parties (secret sharing or multi-party computation) so that no single party learns the fingerprint, and does any asymmetric fingerprinting scheme get non-framing without public-key assumptions?

**Searches.** OpenAlex full-text search, 20 queries, top 12–15 results each, titles read and 12 abstracts opened: "secret sharing buyer-seller watermarking"; "multiparty computation watermark embedding"; "secure multi-party computation fingerprinting protocol"; "unconditionally secure asymmetric fingerprinting"; "information-theoretically secure fingerprinting traitor tracing asymmetric"; "distributed watermarking threshold secret sharing"; "client-side embedding look-up table secure"; "honest majority watermarking protocol"; "secret-shared watermark embedding"; "unconditionally secure traitor tracing arbiter"; "joint fingerprinting and decryption secret sharing"; "non-colluding servers fingerprinting watermark"; "multiple servers buyer seller watermarking"; "asymmetric traceability unconditionally secure"; "unconditionally secure asymmetric traitor tracing"; "everlasting security watermarking"; "post-quantum buyer-seller watermarking protocol"; "lattice homomorphic encryption watermark embedding encrypted domain asymmetric fingerprinting"; "secret sharing look-up table decryption watermark"; "distributed key generation watermarking content distribution". IACR ePrint search: "asymmetric fingerprinting"; "buyer-seller watermarking"; "anonymous fingerprinting"; "watermarking secret sharing"; "traitor tracing unconditionally secure". One general web search (only generic MPC news). Not searched: Google Scholar, IEEE Xplore, ACM DL, DBLP.

| Work | Read | What it does | Bearing on LeakTrace |
|---|---|---|---|
| Y. Wang, "Contributions to traceability schemes", PhD thesis, Univ. Wollongong, 2001 (ch. 4 appears to correspond to Safavi-Naini & Wang, "A combinatorial approach to asymmetric traitor tracing", COCOON 2000, LNCS 1858, item 3 of the thesis publication list; not checked) | Abstract, §1 survey of asymmetric schemes, ch. 4 model, attacks, definition and conclusion read; constructions §4.2–4.3 not read | **Unconditionally secure asymmetric traceability.** The merchant embeds only part of the fingerprint (positions M); a **trusted arbiter** who alone knows all positions embeds the rest and hands the copy straight to the buyer. Non-framing (P3: an accusation of an innocent buyer is always rejected) holds without computational assumptions. The model excludes a merchant that uses a pirate copy (merchant–buyer collusion) | **Important.** Non-framing without public-key assumptions is published, so NOVELTY.md §2's observation is false as written (see the correction there). The price is a single fully trusted arbiter at release and accusation. Direction 4 is, in effect, this arbiter distributed over the witness quorum and applied to client-side LUT embedding |
| K. Kurosawa, Y. Desmedt, "Optimum traitor tracing and asymmetric schemes", EUROCRYPT 1998, LNCS 1462 | **Not read**; known only from Wang's §1 survey | Per Wang: a computationally secure asymmetric scheme where c **agents cooperatively generate the user keys**, and the first unconditionally secure asymmetric scheme (polynomials over finite fields; tracing by the arbiter; subject to an extension of a Stinson–Wei attack) | Closest to direction 4's idea of several parties jointly generating a recipient's key. Broadcast-encryption keys, not watermark LUTs. Must be read before direction 4 is described as anything new |
| Xu, "A new joint fingerprinting and decryption scheme based on a lattice problem", IACR ePrint 2010/247 | Abstract snippet only | Joint fingerprinting and decryption whose security rests on a lattice problem; usable as traitor tracing or buyer–seller | Relevant to **direction 1** (post-quantum assumption instead of Paillier), not to direction 4. Not peer-reviewed as far as checked |
| PrivMark, IEEE ICC 2026, doi 10.1109/ICC59461.2026.11587775 (arXiv 2509.24624) | Abstract | MPC (SecretFlow-SPU / ABY3, three-party replicated secret sharing) to watermark LLM output without any one party seeing the model weights | Shows honest-majority MPC watermark embedding exists, but it hides the *model*, not a recipient's fingerprint; no asymmetric or anti-framing goal |
| Collaborative Threshold Watermarking, ICML 2026 (arXiv 2602.10765) | Abstract | Federated-learning clients embed a shared watermark; the key is (t, K) secret-shared so only t clients can verify | Secret-shared watermark *key* for ownership, not per-recipient fingerprints |
| Prins, Erkin, Lagendijk 2007 (EURASIP JIS); Piva, Bianchi, De Rosa 2010 (TIFS, client-side ST-DM); a 2025 asymmetric fingerprinting scheme for 3D models (Trans. in GIS, CRT-Paillier); Lagendijk et al. 2012 and Bianchi–Piva 2013 (IEEE SPM tutorials) | Abstracts | Homomorphic-encryption or LUT-based embedding | No secret-sharing or information-theoretic hiding; same assumption class as Bianchi–Piva |
| KTH theses 2015 and 2017 (buyer–seller watermarking with untrusted providers / blockchain); Puppy 2023 (publicly verifiable watermark detection via TEE or 2PC) | Abstracts | Different problems (distribution through untrusted providers; public detection) | Not direction 4 |

**Conclusion (search only, not a proof of anything).** No work found computes a recipient's client-side decryption LUT among several parties so that the fingerprint stays information-theoretically hidden. But the two ingredients are both published: unconditional non-framing via a trusted arbiter (Wang / Safavi-Naini 2000–2001; Kurosawa–Desmedt 1998) and honest-majority MPC for watermark embedding (PrivMark 2026). A reviewer would likely read direction 4 as "replace the trusted arbiter with a threshold of witnesses", which is a standard step. Any contribution would have to come from what the combination enables (no single trusted party at release, accusation evidence that a judge can check from the witnessed log after any public-key break), and must cite both lines. Next reading: Kurosawa–Desmedt 1998 and Wang ch. 4 constructions in full.

## Next steps

1. ~~Read Bianchi–Piva–Shullani 2015 in full~~ (done 21 Dec 2026; fails the requirement as published, see above).
2. Read Rial et al. 2010 for the registration, encrypted-fingerprint and identity-commitment steps, and answer the binding question above. **Blocked: needs Keshav** (IEEE Xplore download).
3. ~~Prior-art search for direction 4~~ (done 21 Dec 2026, above). Next: read Kurosawa–Desmedt 1998 and the constructions in Wang 2001 ch. 4 in full; DBLP and Google Scholar still unsearched.
4. File types (22 Dec 2026, `scripts/format_capacity.py`, `docs/paper/generated/format_capacity.md`): Word and PowerPoint files hold letter shifts through their own character-spacing setting; after layout by LibreOffice, 0.14 mm asked for was 0.14 mm found (median) and every letter moved the right way. Spacing must never be negative, because LibreOffice ignores that on a single letter; the text gets slightly wider instead. Microsoft Office is not tested. Excel and Access store values, not letter positions, so they can carry shifts only in a PDF or a print, and copying the values removes them. Slides and small tables hold few positions (medians of 10 to 54 per page in small public test files, against 1,403 on a full page of text), so many real files are too short for an accusation.
5. Keshav picks a direction (1, 3, 4 or 5; 2 is subsumed by 4 unless a two-party information-theoretic method turns up). Before picking 5, confirm the simulated capacity with real photos and prints (`scripts/page_capacity.py make` and `read`). Then write the hiding argument for the release transcript; until then the paper keeps its \PENDING marker.
