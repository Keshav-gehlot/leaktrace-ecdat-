# CONTEXT: working memory of the project

Asked for by Keshav on 24 Dec 2026: one file to put all the context in, and to read it when needed.

**How this file is used**
- **Read it** at the start of a session, after a conversation was summarised or a machine restarted, and whenever a fact about
  the current work is missing. Read the one section that is needed.
- **Write to it** before a long run, after a decision or a measured result, and before a session ends.
- **It shows the present, not the past.** Replace what is outdated. History goes to the run log in `AUTOPILOT.md`, rules and
  decisions to `CLAUDE.md`, the novelty record to `docs/NOVELTY.md`.
- **This repository is public.** Never put in here: keys, tokens, account or project IDs, e-mail addresses, names of teammates,
  paths on anybody's computer. If such a fact is missing, ask Keshav.
- A note here is a record, not a permission: merging, deleting, sending mail and changing decisions still need Keshav's word.

Last updated: 24 Dec 2026 (UTC)

## 1. Now
**Task:** "Rebuild the paper around counted comparisons and update the slides" (Keshav, 24 Dec 2026).

| Step | State |
|---|---|
| New `docs/paper/leaktrace.tex`, full (7 pages) and six-page version; old text in `docs/paper/later/` | written; prints "not measured" until the two runs below are in |
| Leaked file as text, PDF, retyped, photo, scan (`scripts/leak_formats_experiment.py`) | full run going on, 24 of 30 documents at 19:00 UTC |
| Cost of a counted comparison (`scripts/looks_cost.py`) | starts by itself after it, about 25 minutes; keep the machine quiet meanwhile |
| Then: `python scripts/paper_stats.py`, `python scripts/paper_figures.py`, build both PDFs, look at every page, check the sentences around the new numbers | to do |
| Search data with the fixed rule, references, macros, register, five new tests (mapped in `review1_testcases.py`) | done |
| Notes (NOVELTY §11, COUNTED_COMPARISONS, PROJECT_DOCUMENT §11, CLAUDE, plans) | done; PDF and Word copy of the project document to rebuild |
| Review 1 slides: three new ones (3 gaps, 4 objectives, 5 claim), article slide; validation form points 9, 10, 15; disclosure point 12 | done |
| Full test run, new counts everywhere (1436 runs / 769 cases / 1101 without databases before; five more expected), new draft pull request, send files | to do |

**Branch:** `claude/work-on-a-and-b`. Pull requests 1 to 3 are merged, so this work needs a new draft pull request.

## 2. The paper that is being written
**Title (Keshav agreed to the change with the request above):** "How Many Copies Did You Compare? Leak Accusations Whose Error
Covers the Whole Search".

**Only main claim (a candidate, not reviewed by a cryptographer):** a leak accusation whose error limit holds however many files
were compared, with a number of comparisons that an outsider can check.

**Where it goes:** IEEE WIFS 2027 first (Lille, 6–10 Dec 2027, deadline not announced; in 2026: 22 July, six pages with
everything, single-blind). Later a longer version to IEEE TIFS. The full version stays at 11 pages or less.

**Outline**
1. Introduction: a hidden search makes innocent people match.
2. Setting: the owner accuses, a witness draws the marks and compares, a witnessed log, an outside verifier.
3. Definitions: search soundness; countability.
4. Why somebody else has to compare: Proposition 1 and the strict fixed rule as the alternative.
5. Counted comparisons: mechanism, rule, Theorem 1 (search soundness), Theorem 2 (countability).
6. Price against a fixed rule.
7. Implementation and measurements. 8. Related work. 9. Limits and ethics.

**Proposition 1 (counting is necessary).** An accuser who can test files alone tests L of them and runs the protocol only on the
first that fits. Everybody else sees exactly what an honest accuser with one file shows them. So no log and no witness can tell
the two apart, and only a rule that is strict enough for the largest affordable search is left. STAR (2019) says this in words as
an assumption; that has to be credited.

**Theorem 2 (countability).** If a verifier accepts number n, the witness compared at most n − 1 other readings before. It rests
on signatures, one signed look per number, and collision resistance. The log adds the order (number before result) and makes two
different looks with one number a proof against the witness.

**What must be said honestly**
- The step from the counting proof to the real protocol is argued by hand.
- A witness who works with the accuser can compare without a number.
- The reading of the found file is the server's own statement.
- The limit holds per document, for up to 100 recipients.
- Four or more people together, or rewriting the text, defeat the mark.
- A match shows whose copy was used, not who leaked it.
- No real photos, prints or people yet.
- If the number of files were known beforehand, a fixed rule would be slightly cheaper. Counting pays because nobody knows it.

## 3. Numbers in use
Generated files are the source: `docs/paper/generated/`. These are for orientation.

- **Whole error of the counted rule:** 0.873/1000 + 0.111/1000 = 0.984/1000 per document.
- **Simulation, 1,000 documents, nobody leaked:** one rule per file names an innocent person in 0, 7, 70 and 490 documents after
  1, 10, 100 and 1,000 files. Counted: 0 each time.
- **Score attack:** 101 questions to a tester that shows scores framed the chosen person in 1,000 of 1,000 runs. Counted: 0.

Places needed in the document (one person / two together / one of two alone / three together):

| | Places |
|---|---|
| Fixed rule, safe for 1,000 hidden files | 32 / 99 / 198 / 237 |
| Fixed rule, safe for 10^6 | 39 / 122 / 261 / 283 |
| Fixed rule, safe for 10^12 | 59 / 167 / 384 / 375 |
| Counted, file 1 | 32 / 83 / 160 / 204 |
| Counted, file 111 | 34 / 108 / 234 / 260 |
| Counted, file 1,111 | 38 / 117 / 260 / 279 |

- **Pilots only, not for the paper:** formats with 4 documents: one leaker always found; two who mix 93.8–100 %; nobody reported
  without a leaker. Cost with 12 files: numbering 0.05 s, comparing 1.1–1.3 s, outside check 0.1 s, package about 1.5 MB.

## 4. Closest work, and what we may say
- **Kuribayashi and Funabiki 2019** (read in full): a delegated server answers yes or no; the number of requests "is limited".
  No number, no total error, no way for a judge to check it. False positive 10^-8 per run. Describe it fairly: one author was a
  general chair of WIFS 2026.
- **STAR 2019** (design and threat model read): numbered certificates in a public log; it assumes that the data owner does not
  collude with the testers. In a leak case the owner is the tester.
- **Charpentier et al. 2011** (read in full): the provider learns half of each codeword and makes the list of suspects with it;
  a judge uses the rest.
- **Accountable decryption** (Ryan 2017; Li et al. 2024): "log first, result second" comes from there.
- **Dwork et al. 2015; Steinke and Ullman 2016:** adaptive questions; the tester is trusted there.
- **National Research Council 1996, recommendation 5.1:** multiply the random-match probability by the size of the database.
- **VanderPlas et al. 2024:** the number of comparisons has to be reported. We make that number checkable.
- **PVMark 2026:** proves that a detector ran correctly, not how often.

**Files that describe the paper and have to match it:** `docs/NOVELTY.md`, `docs/COUNTED_COMPARISONS.md`,
`docs/PROJECT_STATEMENT.md`, `docs/PROJECT_DOCUMENT.md` §11, `docs/PROJECT_BRIEF.md`, `docs/REFERENCES.md`, `README.md`,
`CLAUDE.md` §§1–3 and 7, `AUTOPILOT.md`, and in `docs/paper/`: `PAPER_LENGTH_PLAN.md`, `SUBMISSION_CHECKLIST.md`,
`EXPERIMENT_PLAN.md`, `SUPERVISOR_REVIEW.md`, `FILLING_RESULTS.md`.

## 5. Waiting for Keshav
- Try the newest Windows installer: does the console open already signed in, and does the laptop connect?
- Put the update key on GitHub (`docs/INSTALL.md`, "Updates"). The next merge into `main` then publishes the first version that
  updates itself. Never ask for the key's content.
- A cryptographer's review, counted comparisons first.
- Photos and prints of the test pages; a small test with real people (`docs/PERSONAL_TEST.md`).
- Review 1 date: the papers say both 9 January and 23–30 January 2027.
- Author list, department and funding for the paper; an open-source licence.
- The remote branch `claude/mac-diagnosis` is no longer needed: ask before deleting it.

## 6. Commands
In the commands, `python` is the project's environment, and the PostgreSQL and MongoDB addresses are local test servers.

```bash
python -m pytest -q -n 3 --dist worksteal tests
```

```bash
LEAKTRACE_TEST_PG=… LEAKTRACE_TEST_MONGO=… LEAKTRACE_TEST_BC=… PYTEST_ADDOPTS="-n 3 --dist worksteal" python scripts/review1_testcases.py
```

```bash
python scripts/leak_formats_experiment.py FOLDER 30 --write
```

```bash
python scripts/looks_cost.py FOLDER 1000 3 --write
```

- **Long runs** keep what each part gave in FOLDER and go on after a stop. Never measure time while another run is going.
- **Paper:** pdflatex, bibtex, pdflatex twice; the short version with `\def\SHORT{1}\input{leaktrace.tex}`.
- **After new tests:** map them in `scripts/review1_testcases.py`, run it, then update the counts everywhere (`CLAUDE.md` §8).

## 7. Lessons that cost time
- A restart of the machine ends background runs and the test databases. Check both first.
- Replacing `module.time.time` changes the clock of the whole program. Measure with `time.perf_counter()`.
- Don't change code while a full test run is going.
- Before recommending a method, calculate the simplest alternative. "Why not just a stricter rule?" was missed at first.
