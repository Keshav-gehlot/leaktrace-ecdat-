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

Last updated: 1 Jan 2027 (IST)

## 1. Now
**State of `main` (27 Dec 2026):** the paper built around counted comparisons (#5), innocent people beside a leaker (#6), the stricter
rule for group reports with backups and request times (#7), four rounds of bug fixes (`tests/test_bug_hunt.py`), and the twelve faults that
the check of the whole project found; since then the nightly runs of 28 December to 1 January (run log in `AUTOPILOT.md`). No self-updating version is published, because the update key is not on GitHub.

**Keshav, 27 Dec 2026:** "yes, combine them, fix all 12 faults and merge into main".

| What | State |
|---|---|
| Pull requests #6 and #7 | in `main` |
| The stricter rule in the program | built: everybody in a report about two or three people has to explain places that the others cannot (`accusation.explained`, `together`, `meets`). Documents set up before keep the rule in their log |
| Audit with the 32 points | docs/PRODUCTION_READINESS.md; built for it: `ops.py` (backups, request times, fault lines, `GET /health`, and since 28 Dec a share of requests for everybody), time limits for PostgreSQL and, since 1 Jan 2027, for a connection pooler that never answers (needs psycopg 3.3.6), docs/OPERATIONS.md, `scripts/load_check.py` |
| Review 1 | 1,576 test runs in 865 cases (1 Jan 2027), in the slides and the three forms too. `scripts/review1_testcases.py` refuses a case whose criterion is not in the backlog; `scripts/document_copies.py` rebuilds the Word files, the guide and the project PDF. The slides and the three forms are changed by hand |

**What the rule does.** With an honest witness, nobody whose copy was not used is named in more than 1 of 1,000 documents, alone or beside others, for any number of files, also if the accuser has helpers (`proofs/Named.v`).
Two people who mix whole copies are always found from **111** places on, three from **379** (`proofs/Found.v`; before: 83 and 204). The first estimate, "about 115 and 300", was wrong for three people. No cryptographer has reviewed any of it.

**Next, in this order**
1. Keshav: protect `main` on GitHub before the update key is set there. From then on every push to `main` publishes a signed update.
2. The open findings in docs/PRODUCTION_READINESS.md.
3. What only people can give: a cryptographer's check, real photos and prints, people with marked copies, the Scopus and Web of Science searches.
4. Architecture step 2 after Review 1.

**Not to be done:** privacy notice drafts in Hindi and Tamil (Keshav, 25 Dec 2026).

## 2. The paper that is being written
**Title (agreed by Keshav on 24 Dec 2026):** "How Many Copies Did You Compare? Leak Accusations Whose Error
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
- Encryption and signatures rest on the same kind of lattice. One advance could end both, and the deliveries pass through the owner (section on limits, 28 Dec 2026).
- Four or more people together, or rewriting the text, defeat the mark.
- A match shows whose copy was used, not who leaked it.
- No real photos, prints or people yet.
- If the number of files were known beforehand, a fixed rule would be slightly cheaper. Counting pays because nobody knows it.

## 3. Numbers in use
Generated files are the source: `docs/paper/generated/`. These are for orientation.

- **Whole error of the counted rule:** 0.826/1000 + 0.107/1000 = 0.932/1000 per document, for anybody named, alone or beside others.
- **Simulation, 1,000 documents, nobody leaked:** one rule per file names an innocent person in 0, 7, 70 and 490 documents after
  1, 10, 100 and 1,000 files. Counted: 0 each time.
- **Score attack:** 101 questions to a tester that shows scores framed the chosen person in 1,000 of 1,000 runs. Counted: 0.

Places needed in the document (one person / two always / one of two alone / three always):

| | Places |
|---|---|
| Fixed rule, safe for 1,000 hidden files | 32 / 141 / 203 / 466 |
| Fixed rule, safe for 10^6 | 39 / 185 / 263 / 596 |
| Fixed rule, safe for 10^12 | 59 / 273 / 386 / 854 |
| Counted, file 1 | 32 / 111 / 160 / 379 |
| Counted, file 111 | 34 / 161 / 237 / 531 |
| Counted, file 1,111 | 38 / 179 / 263 / 584 |

- **Formats** (30 documents, 120 places, 300 judgements each, rule of 26 Dec 2026): one leaker always found; two who mix 100 % as file number 1 (85.3 % from a photo),
  but only 11 to 16.7 % as number 1,111, for which 120 places are too few; one who swaps a fifth of the places 90.7 to 98 %, then 25 to 47.3 %. Nobody reported without a leaker in 18,000 judgements.
- **Cost** (100 people, 379 places, 3 × 1,000 files): comparing 0.8 s at first, 1.9 s on average for files 101 to 1,000; package 1.5 to 7.2 MB;
  outside check 0.06 to 0.30 s; 12 of 12 leakers and nobody else reported.

## 4. Closest work, and what we may say
- **Kuribayashi and Funabiki 2019** (read in full): a delegated server answers yes or no; the number of requests "is limited".
  No number, no total error, no way for a judge to check it. False positive 10^-8 per run. Describe it fairly: one author was a
  general chair of WIFS 2026.
- **Opal, Dec 2026** (arXiv 2612.20280, by the group behind ZK-Trace; read in parts): a proof that an AI model is somebody's, with a dishonest owner; the verifier charges every session, broken-off ones too,
  and adds up their errors. So "somebody else counts the accuser's attempts" is not ours any more. Ours: that this misses what the owner tries alone, and a scheme in which the owner cannot try alone.
- **Huang, Abbasi, Reiter, Dec 2026** (arXiv 2612.21343, read in parts): evidence of data use must not come from a claimant who searches or reports selectively. A requirement, no mechanism.
- **STAR 2019** (design and threat model read): numbered certificates in a public log; it assumes that the data owner does not
  collude with the testers. In a leak case the owner is the tester.
- **Charpentier et al. 2011** (read in full): the provider learns half of each codeword and makes the list of suspects with it;
  a judge uses the rest.
- **Accountable decryption** (Ryan 2017; Li et al. 2024): "log first, result second" comes from there.
- **Dwork et al. 2015; Steinke and Ullman 2016:** adaptive questions; the tester is trusted there.
- **National Research Council 1996, recommendation 5.1:** multiply the random-match probability by the size of the database.
- **VanderPlas et al. 2024:** the number of comparisons has to be reported. We make that number checkable.
- **ZK-Trace 2026** (IEEE TAES; extracts read, see #6): an error limit per investigation and an honest tracer; it says that repeated investigations need a total budget of their own.
- **Meerwald and Furon 2012:** the idea behind the stricter rule. Not ours.
- **PVMark 2026:** proves that a detector ran correctly, not how often.

**Files that describe the paper and have to match it:** `docs/NOVELTY.md`, `docs/COUNTED_COMPARISONS.md`,
`docs/PROJECT_STATEMENT.md`, `docs/PROJECT_DOCUMENT.md` §11, `docs/PROJECT_BRIEF.md`, `docs/REFERENCES.md`, `README.md`,
`CLAUDE.md` §§1–3 and 7, `AUTOPILOT.md`, and in `docs/paper/`: `PAPER_LENGTH_PLAN.md`, `SUBMISSION_CHECKLIST.md`,
`EXPERIMENT_PLAN.md`, `SUPERVISOR_REVIEW.md`, `FILLING_RESULTS.md`.
**How anything is tested, and what would refute each claim:** `docs/METHODOLOGY.md` (1 Jan 2027). A new experiment follows its section 6.

## 5. Waiting for Keshav
- Try the newest Windows installer: does the console open already signed in, and does the laptop connect?
- Put the update key on GitHub (`docs/INSTALL.md`, "Updates"). The next merge into `main` then publishes the first version that
  updates itself. Never ask for the key's content.
- A cryptographer's review, counted comparisons first.
- Photos and prints of the test pages; a small test with real people (`docs/PERSONAL_TEST.md`).
- Review 1 date: the papers say both 9 January and 23–30 January 2027.
- Author list, department and funding for the paper; an open-source licence.
- The remote branches `claude/mac-diagnosis`, `ccr-e5ff6a73-lyedb4` (taken over into #6) and the merged `fix/` and `autopilot/` ones are no longer needed: ask before deleting them.

## 6. Commands
In the commands, `python` is the project's environment, and the PostgreSQL and MongoDB addresses are local test servers.

```bash
python -m pytest -q -n 3 --dist worksteal tests
```

```bash
LEAKTRACE_TEST_PG=… LEAKTRACE_TEST_MONGO=… LEAKTRACE_TEST_BC=… LEAKTRACE_TEST_BROWSER=chrome PYTEST_ADDOPTS="-n 3 --dist worksteal" python scripts/review1_testcases.py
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
- The files in `web/` and the script in `console.html` share all their names. Only `tests/test_pages.py` runs them: it opens every page in a browser, and without LEAKTRACE_TEST_BROWSER it is skipped. Run it after every change there.
- A page element has names of its own (`part`, `title`, `hidden`): a value stored under one of them is lost or never missing.
- A restart of the machine ends background runs and the test databases. Check both first.
- Replacing `module.time.time` changes the clock of the whole program. Measure with `time.perf_counter()`.
- Don't change code while a full test run is going.
- Before recommending a method, calculate the simplest alternative. "Why not just a stricter rule?" was missed at first.
- Several sessions work on this repository at the same time. Fetch `main` and the open pull requests before starting and again before pushing.
- A limit covers only what its definition counts as wrong. Ask what an accuser with a helper can do, not only one who works alone.
- A red build is a finding until its log says otherwise. The Windows step that failed on 27 Dec 2026 looked like an unsteady test; the picture of the screen showed the app's window frozen for good.
- Python looks for garbage in whichever thread makes the next object, and a tkinter picture can only be freed by the window's thread. So the window looks for garbage itself (`device_app.py`, `_drain`). Its tests (`tests/test_window.py`) need a Python with tkinter, and `xvfb-run` on Linux without a screen; otherwise they are skipped.
