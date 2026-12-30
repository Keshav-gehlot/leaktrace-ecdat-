# Claim audit, 31 December 2026

**What this is:** an in-project AI reading by the session that also drafts the paper. It is not an outside review and not the internal review, which needs a separate session.
**What was read:** abstract, introduction, conclusion and acknowledgment of `docs/paper/leaktrace.tex`, compared with the proofs, scripts, data files and tests they rest on. The other sections were read only where a claim points to them.
**Not done:** nobody checked the two definitions, Proposition 1, Theorem 2 or the step from the game to the protocol. No faults were planted to test the checks, by the project's own rule.

Status words: *proved by hand* (a written proof, no computation), *machine-checked* (accepted by Coq, without axioms), *measured* or *simulated* (a script wrote the number), *cited* (a published result), *candidate* (stated within the reach of the searches).

## Found and corrected today
| # | Sentence | What was wrong | Now |
|---|---|---|---|
| F1 | Conclusion: "then one error limit covers every file that will ever be compared" | left out three conditions that the abstract names: honest witness, one document, at most 100 recipients | all three are in the sentence |
| F2 | Introduction: "the accuser is usually the owner" | a statement of frequency without a source | "In the leak cases studied here, the accuser is the owner of the document" |
| F3 | Proof of Theorem 1: later files contribute "0.107" in 1,000 | the exact sum is 0.10646, so this was a bound written as a value; `docs/PERSONAL_COPIES_PROOF.md` rounds it to 0.106 | "less than 0.826" and "less than 0.107" |
| F4 | Conclusion: the usual error rate "answers a question that nobody in a leak case asked" | opinion | "leaves out how many comparisons there were" |
| F5 | Related work: public pages searched "from 24 to 30 December" | the record shows them for 24 December only; the later searches used OpenAlex, Crossref and an index of arXiv papers | both dates and all sources are named |
| F6 | Section VII-B compared the counted rule only with a rule that is not corrected at all | the fairer comparisons were calculated on 25 December (`generated/beside_baselines.csv`), but the paper did not show them. A reader could think that the rule itself is what protects | Section VII-B says that a corrected rule keeps its promise for as many files as it was built for, that our own rule fails like it if the accuser hides its tries, and that an honest accuser needs no witness |

## Every claim in the abstract, the introduction and the conclusion
| # | Claim | Status | Evidence | What it does not say |
|---|---|---|---|---|
| 1 | One comparison's error rate says little without the number of comparisons; *L* independent ones give 1 - (1 - α)^L | proved by hand (one line) | introduction | nothing about comparisons that depend on each other |
| 2 | Logs, witnesses and time stamps cannot repair this while the owner can test alone | proved by hand | Proposition 1 and its proof | the test has a fixed yes or no for each file. Tests with a random outcome, as in Opal, are open. **No cryptographer has read it** |
| 3 | Asymmetric fingerprinting offers a way out | cited | Pfitzmann and Schunter 1996, Memon and Wong 2001 | not our idea; needs somebody else who compares |
| 4 | The witness numbers and signs each file, the number is logged before a result, the rule gets stricter | in the program | `looks.py`, `personal.py`; `test_there_is_no_result_before_the_number_is_in_a_log_the_witness_signed`, `test_a_later_file_has_to_fit_better` | the same reading keeps its number; a changed reading gets a new one |
| 5 | A wrong report in at most 1 of 1,000 documents, for any number of files | machine-checked for the game; **by hand for the protocol** | `proofs/Named.v`, `nobody_named` (CI job "proofs"); sum recalculated today with exact fractions: 0.82558 + 0.10646 = 0.93204 in 1,000 | honest witness, at most 100 recipients, 32 to 2,000 places, one document. An owner of 1,000 documents has to expect up to one wrong report |
| 6 | It also covers people named beside a helper of the accuser | machine-checked | the same theorem: every person beside every one or two others | groups of four and more are never reported |
| 7 | 490 of 1,000 documents against 0 after 1,000 files | simulated | `scripts/search_experiment.py`, `generated/search_synthetic.csv`, `paper_stats.py --check` | random files, simulated recipients. The fixed rule is an easy opponent; for an honest accuser a corrected rule does as well (Section VII-B since today) |
| 8 | Price, running cost and limits are reported | measured and calculated | Tables II, IV and V, `docs/paper/FILLING_RESULTS.md` | one virtual machine, no network, no real leak |
| 9 | The National Research Council multiplies by the size of the database; VanderPlas et al. want the number of comparisons reported | cited | recommendation 5.1 read; VanderPlas et al. read in extracts | both trust the examiner's number |
| 10 | Two definitions: search soundness and countability | definition | Section III | whether they are the right ones is a question for a cryptographer |
| 11 | A stated number cannot be too low | proved by hand | Theorem 2; `test_a_chain_of_numbers_shows_a_gap_a_swap_and_a_stranger`, `test_an_outsider_sees_every_try_and_recalculates_the_match` | honest witness that keeps its state |
| 12 | An outsider can check an accusation without the server | in the program | `verify.py`, `test_an_outsider_sees_every_try_and_recalculates_the_match` | for a group, the outsider relies on the witness's signature for the agreement |
| 13 | "As far as we found, no fingerprinting scheme states an error over all comparisons and lets an outsider check their number" | candidate | `docs/NOVELTY.md` 10.1, 11.3 | **Not reached: Scopus, Web of Science, Google Scholar, closed papers.** A search does not show that something is new |
| 14 | An accusation should state how many files were compared | recommendation | follows from 1 and 2 | |

## Open, and who can close it
- Claims 2, 5, 10 and 11: a cryptographer.
- Claim 13: somebody with access to Scopus and Web of Science (`SEARCH_SCOPUS_WOS.md`).
- Claims 7 and 8 for real files: one experiment with a phone and a printer (`EXPERIMENT_PLAN.md`, E1b).
- Acknowledgment, "The author reviewed, edited and takes responsibility for all content": only Keshav can confirm this. It is marked in the PDF.
