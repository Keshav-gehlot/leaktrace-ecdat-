# Inventory-driven evidence renewal: algorithm, property and first result

Part B of the candidate claim (docs/NOVELTY.md §7). Code: `src/leaktrace/renewal.py`; tests: `tests/test_renewal.py`; experiment: `scripts/renewal_experiment.py`. Renewal batches are signed with SLH-DSA-SHA2-256s (FIPS 205, hash-based, NIST category 5), so renewed evidence rests on hash functions only. Written 20 Dec 2026 by the drafting session; not reviewed by anyone outside the project.

## Problem
Release evidence (receipts, signed tree heads, cosignatures) is signed and hashed with algorithms that will be retired. RFC 4998 keeps archived data verifiable by adding renewal links: a timestamp renewal when a signature algorithm weakens, a hash-tree renewal (re-hash of the content) when a hash weakens. RFC 4998 says *how* to renew; it does not say *which* records need which renewal *when*. In practice that is a fixed schedule. LeakTrace's forward non-frameability (part A) depends on the timeline of each record surviving, so a missed renewal silently voids an accusation.

## Algorithm
Each link records its dependencies as (algorithm, role) pairs using the same names ECDAT writes into the CBOM. A policy gives each algorithm a deadline. At each planner run (time `now`, look-ahead `margin`):

1. For each record, compute two times from its chain:
   - `until`: the earliest deadline of the newest link's dependencies;
   - `hash_due`: the earliest hash deadline of **any** link that no later rehash link has re-bound. A timestamp renewal does not re-bind the content, so the content still rests on the older hash; looking only at the newest link misses this (the first version of the planner did, and the independent verifier caught it).
2. If both are later than `now + margin`, skip. If either is already past, report the record as lapsed (it cannot be repaired).
3. If `hash_due ≤ now + margin`, schedule a **rehash** renewal (needs the content; if it is gone, report it). Otherwise schedule a **timestamp** renewal.
4. Refuse to renew with a signature or hash algorithm that is itself due within the margin.
5. Put one leaf per scheduled record into a Merkle tree and sign its root once (RFC 4998-style batching): one signature per run, an O(log n) inclusion proof per record.

## Property: deadline soundness
`verify_chain(content, chain, t)` accepts iff the origin commits to the content; every renewal link binds the previous link, is in its signed batch, carries a valid signature from a trusted key, and was made before the previous link expired; every link whose hash expired by `t` has a later rehash link made before that hash's deadline whose digest matches the content; and some link is still trusted at `t`. `uncovered(...)` lists every (record, t) where this fails.

**Claim (status: conjectured, proof sketch only).** If the planner runs at least once every `margin` time units, every renewal algorithm it uses is trusted beyond `now + margin`, and the content of every record with an expiring hash is available, then no record that is sound when first logged is ever uncovered. Sketch: induction on planner runs. A record not renewed at run `r` has `min(until, hash_due) > now_r + margin ≥ now_{r+1}`, so at run `r+1` it is either still safe or due and renewed strictly before its deadline; a new link is trusted beyond `now + margin` by rule 4. Not yet checked by anyone else; the temporal-anchoring assumption (W3: the creation time in a link is trustworthy) is outside this sketch.

## Dependencies are bound (22 Dec 2026)
The first version kept a record's dependency list outside the hash chain, so removing a label made an expired, unrenewed record verify. Now (a) the list is part of the hashed origin link (`DOMAIN` v2, unambiguous encoding), and (b) the planner and `verify_chain` take the list recomputed from the record (`inventory.depends_on`) and refuse a chain whose origin says anything else. (b) is what stops a label removed *before* the first renewal; (a) alone would not. The property above therefore reads: `verify_chain(content, chain, t, …, evidence_deps)` with `evidence_deps` taken from the record, never from the chain.

Deadlines are effective deadlines: the earliest of the algorithm's own and those of every primitive inside it (`inventory.policy`, from the CBOM's `dependencies`). A scheme whose constituent has no deadline is refused, not guessed.

## Baseline without an inventory (22 Dec 2026)
`scripts/planner_baselines.py` → `docs/paper/generated/planner_baselines_synthetic.md`. A planner that reads only the receipt's own fields does exactly as well for every algorithm the receipt names. It loses only for primitives inside a scheme (SHAKE-256 inside ML-DSA), and stops losing once it is given a fixed table of those, without any scan. Discussion and what it means for the claim: docs/NOVELTY.md §8.2.

## Tests and their power
First version (20 Dec 2026): 20 tests (one signs renewals with SLH-DSA). Planted faults: 12 of 12 caught after two tests were added (rehash digest bound to other content; wrong content against an unrenewed record). Faults: planner looks only at the newest link's hash; planner never rehashes; look-ahead off by one; verifier skips previous-link binding, inclusion, signature, key trust, the made-before-expiry check, the rehash requirement, the rehash content check, the origin content check; validity walk uses `≥` at the deadline.

## First result: [SYNTHETIC]
`docs/paper/generated/renewal_synthetic.md` (300 records, 3 seeds, years 2026–2049, illustrative deadlines, renewal signature SLH-DSA-SHA2-128s; the figures are identical to an earlier run signed with ML-DSA-87, as expected, since the signer does not change what is renewed). Mean over seeds:

| Strategy | renewal links | content reads | signatures | uncovered record-years |
|---|---|---|---|---|
| none | 0 | 0 | 0 | 4983 |
| scheduled timestamp, every 3 years | 2312 | 0 | 8 | 3958 |
| scheduled rehash, every 3 years | 2312 | 2312 | 8 | 1204 |
| scheduled rehash, every year | 6729 | 6729 | 24 | 0 |
| deadline-only: end dates known, records not (added 25 Dec 2026) | 812 | 512 | 3 | 0 |
| inventory-driven, every year | 512 | 328 | 3 | 0 |

Read with care: the planner is given the true deadlines, and the periodic schedules ignore them, so their gap to the planner is mostly by construction. The fair baseline is the deadline-only row: it knows every end date but not which records use what, so it renews the whole archive in the year before each date. It also leaves nothing uncovered and needs the same 3 signatures; the inventory saves about a third of the renewals and of the content reads (1.6 times as many without it). That share follows from the made-up mix of algorithms. Real deadlines (NIST IR 8547 final text) and a real archive are still to come.

## Not claimed
- That batching, timestamp renewal or hash-tree renewal are new: they are RFC 4998.
- Inventory-driven renewal as an idea: it is public advice (NOVELTY.md §8.2); Dilly & Martina (SBSeg 2026) is the closest work and has been read as an abstract only.
- Anything about the SLH-DSA implementation beyond its agreement with NIST's ACVP vectors: it comes from the `slh-dsa` package (0.2.5, LGPL-3.0, one maintainer), not audited by the team.
