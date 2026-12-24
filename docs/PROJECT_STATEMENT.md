# Project statement, checked

The team's own text and slides (abstract, problem, gaps G1 to G6, objectives O1 to O6), checked on 24 December 2026 against the market study
(`docs/COMPETITORS.md`), the literature notes (`docs/NOVELTY.md`) and the code. **The slides themselves were not changed.** Section 4 has text ready to use.

## 1. In short
- **The problem statement is right and stays.** "How can a leaked document be traced to a candidate session, with evidence that stays trustworthy as algorithms
  age?" is a better question than "how do we find and remove leaks", because the second one is already sold.
- **G1 and G3 hold, in a narrower form.**
- **G2, G4, G5 and G6 are out of date as they are worded.** A panel member or reviewer can refute each with one link.
- **G6 matters most, because it is in the title.** Archive standards have tied renewal to the lifetime of algorithms since 2009. What is left for us is small.
- **Five phrases promise more than is built** (section 3).

## 2. The six gaps
| Gap | On the slide | What we found | Verdict | Wording that holds |
|---|---|---|---|---|
| **G1** Marks are not evidence | Screen-shooting watermarks recover an ID but do not link it to a signed, logged decryption record | True for the watermarking papers read. But since November 2026 [TraceReceipt](https://tracereceipt.com/docs) sells results with a signed receipt | **Narrow it** | A mark, or a service's signed result, shows what the service decided. It does not show that the rule was fixed before the leak, or that the person received that copy |
| **G2** Collusion under recapture | Screen-shooting watermarks ignore collusion | No longer true: [Chen et al., arXiv 2607.23553](https://arxiv.org/abs/2607.23553) (July 2026) treat collusion of several photographed screens. For pictures, and measured, not proven | **Reword** | Work on photographed marks and collusion exists for pictures. For text documents we found no proven limit on naming an innocent person when recipients collude and the copy is recaptured |
| **G3** Logs need trust | Access logs can be edited by insiders unless signed, append-only and witnessed | The problem is real. The remedy is known (RFC 9162, witness cosigning) | **A requirement, not a research gap** | Keep it as a requirement and cite the remedy |
| **G4** Single-layer crypto discovery | Detectors scan one language's source code; binaries, containers and a standard inventory are missing | **Wrong today.** [IBM Quantum Safe Explorer](https://www.ibm.com/docs/en/quantum-safe/quantum-safe-explorer/2.x?topic=quantum-safe-explorer-overview) reads eight groups of languages and writes a CBOM. [CBOMkit](https://github.com/cbomkit) covers several languages and containers. [Commercial tools](https://www.binarly.io/articles/cbom-generation-tools) read binaries as well. In our own test CBOMkit beat ECDAT on source code (388 of 409 against 335) | **Replace** | Tools for source, binaries and containers exist. They do not say which *stored evidence* depends on what they find |
| **G5** Found is not executed | Detecting a library does not show that its algorithm is used; findings are rarely ranked by risk | Partly answered: [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) gives a value for how likely Java cryptography can run, [DynamicCBOM](https://github.com/SEG-UNIBE/DynamicCBOM) watches OpenSSL calls while a program runs. Commercial tools rank by risk | **Narrow it, and see section 3** | Without running a program one can separate "calls it" from "only contains it". ECDAT does that; it does not observe what runs |
| **G6** Evidence ages | Nothing links a crypto inventory to evidence renewal | **Not true as worded.** [RFC 5698](https://www.rfc-editor.org/rfc/rfc5698.html) (2009) defines a list of algorithms with end dates for exactly this purpose, and its Appendix A.1 checks that each link was renewed while the one before was still suitable. [ETSI TS 119 511](https://www.etsi.org/deliver/etsi_ts/119500_119599/119511/01.02.01_60/ts_119511v010201p.pdf) requires archives to watch the algorithms and renew in time; Germany's BSI has a guideline for it | **Replace** | These standards cover the algorithms a record *names*. They say nothing we found about algorithms it does not name: those inside another algorithm, or in the software that made the record |

**Even the narrow G6 is thin for our own receipts:** a planner with a small fixed table of what is inside each algorithm does as well without any scan
(`docs/NOVELTY.md` §8.2 and §9.6). It needs an archive whose records do not name what they rest on. The title can stay, because the project does this; the paper should not
lean on it.

## 3. What the text promises, and what exists
| Objective | Built and tested | Still open |
|---|---|---|
| **O1** Encryption and key management | AES-256-GCM, key locked to one person with ML-KEM-1024, six checks before a key is released | Hardware key store |
| **O2** Fingerprinting and watermarking | Personal wording for each person (experimental, off by default); codes on "only look" pages | **Real photos and prints; review by a cryptographer.** Rewriting the text removes the mark |
| **O3** Signed receipts and logging | Receipts, log, witnesses, notes compared between witnesses, evidence package | Independent witnesses outside the project |
| **O4** Cryptographic discovery | Source code in Python, C/C++, Java and Go; compiled programs; container images | Fair comparison on code nobody has seen |
| **O5** Inventory and risk | Signed CBOM; status and NIST end date for each algorithm | Ranking by damage to the organisation |
| **O6** Evidence renewal | Planner, renewal under SLH-DSA, check for missed deadlines | Comparison with RFC 5698 and ETSI TS 119 511; a real archive |

**Sentences to change**

| In the text | Why | Better |
|---|---|---|
| "identifying **responsible individuals**" | A match shows whose copy it was, never who acted | "identifying the copy a leak came from, and who received it" |
| "marks each **session's** copy with its own fingerprint" | Today the mark is per person and document, not per session, and it is experimental | "gives each recipient a copy of their own (experimental)" |
| "signed **decryption** receipt" | It proves that the key was released to the person who signed. Nobody can prove that they opened the file | "signed release receipt" |
| "separating detected libraries from algorithms that **actually run**" | ECDAT never runs a program | "separating algorithms that a program calls from those it only contains" |
| "**collusion-resistant** fingerprinting" | Holds for up to three people, in long texts, in simulation | say so, with the numbers |

## 4. Text ready to use
### Abstract
> Confidential documents reach many recipients, and when a copy leaks, identical files do not show whose it was. Services exist that mark each copy, search the
> web and request removal. Their answer, however, has to be believed: an outsider cannot check that the rule for naming a recipient was fixed before the leak, that the
> person received that copy, how many files were compared until one fitted, or that the evidence will still count once today's signatures can be forged.
>
> This project proposes *Leak Attribution with Inventory-Driven Evidence Renewal*, which combines LeakTrace and the Cryptographic Discovery and Analysis Tool (ECDAT).
> LeakTrace releases a document key only after the recipient has signed for it and the receipt stands in a log that independent witnesses have signed. Each recipient's
> copy can carry a wording of its own, so that a leaked copy leads to a candidate recipient. A witness counts every comparison in the log before its result exists, so the stated chance of error covers all of them, and an outsider can check the count. Copies found on public pages are
> followed until they are gone, and a site can check a removal request without seeing the document. ECDAT finds the algorithms that source code, compiled programs and containers use and
> records them in a signed cryptographic inventory. The inventory drives the renewal of exactly those evidence records whose protection is about to expire.
>
> A match is an investigation lead and never proof that a person leaked a document. The prototype runs; the central security proof, tests with real photographs and prints, and an
> independent review are still open.

### Problem statement
> How can a leaked document be traced to the recipient of that copy, found, and removed, with evidence that anyone can check without trusting the organisation that
> collected it, and that stays trustworthy as cryptographic algorithms age?

### Research gaps, for a slide
| | Gap |
|---|---|
| G1 | **A result is not evidence.** Services sign what they decided. Nobody outside can check that it is right, or how many files were compared until one fitted |
| G2 | **Collusion and recapture together, for text.** No proven limit on naming an innocent person was found |
| G3 | **Whoever runs the log can rewrite it,** unless independent witnesses sign it |
| G4 | **Inventories stop at the software.** The tools read do not say which stored evidence depends on what they find |
| G5 | **A site cannot check a removal request** without seeing the confidential original |
| G6 | **Renewal follows what a record names.** Algorithms inside others, or in the software that made it, are missed |

G5 is new and replaces "Found is not executed", which others have partly answered. O4 and O5 then rest on G4, as before. If G5 is used, the removal of copies needs an objective of its own
(or a place in O3).

"Not found" means: not in the papers and pages read so far. It is no proof that nothing exists.
