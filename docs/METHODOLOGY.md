# Methodology of LeakTrace + ECDAT

**Status: 1 January 2027, draft for Keshav.** Written after a survey of how comparable work is done (section 7). The survey and this text were made by an AI inside the project.
It is not a systematic review and nobody outside has checked it. What is only planned is marked **planned**.

## 1. The method in short
The project builds something and then tests whether it does what was promised. In research this is called **design science**: problem, objectives, design, demonstration, evaluation, communication (Peffers et al. 2007).

| Step | In this project | Where |
|---|---|---|
| 1. Problem | A leaked file is compared with many copies, and nobody can check how many comparisons were made before a name was found | [PROJECT_STATEMENT.md](PROJECT_STATEMENT.md), [NOVELTY.md](NOVELTY.md) §11 |
| 2. Objectives that can fail | Every claim with the result that would refute it | section 2 |
| 3. Design | Threat model, witness, counted comparisons, log, ECDAT | [COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md), [architecture](review1/architecture.md) |
| 4. Demonstration | The Review 1 demo and the installed programs: does it run at all? | [demo script](review1/demo_script.md) |
| 5. Evaluation | Proof, tests, simulation, real devices, people, in this order | sections 2 to 5 |
| 6. Communication | Review 1, paper, public code and data | [the paper](paper/leaktrace.pdf) |

**Two kinds of evaluation, never mixed.** *Formative* results came while we were still building and helped us to improve: all experiments so far. *Summative* results judge the finished system after the plan was frozen: none yet.
Formative results may be shown, but not as the final word.

**Each question gets the kind of evidence that can answer it:**
- "Can an innocent person be named?" needs a **proof**. Testing cannot show it: for 1 in 1,000 one would need 2,995 independent documents without a single error, for 1 in a million about three million.
- "Does the program do what the proof says?" needs **tests and simulation**.
- "Are leakers still found after a photo?" needs **real devices**.
- "Do people notice the wordings?" needs **people**, and ethics approval first.

## 2. What is claimed, and how each claim can fail

| Claim or objective | Evidence | It fails if | Today | Still missing |
|---|---|---|---|---|
| **Main claim:** an innocent person is named in at most 1 of 1,000 documents, however many files were compared (up to 100 recipients, honest witness) | Machine-checked proof; simulation compares the program with it | the proof does not compile, or the simulated share is clearly above the limit | proof done; 0 of 1,000 simulated documents after 1,000 files | a cryptographer checks the definitions and the step from protocol to proof |
| The number of comparisons cannot be understated | Argument from signatures and log; refusal tests | a package with a number that is too low is accepted | tests pass | the same review |
| Leakers are still found in real files | Proof of the places needed; experiment E7; real devices (E8) | see E8 in section 5 | found in all files as number 1 if the leaker changes nothing (section 3); photos and scans are simulated | **planned:** E8 |
| **Objective 1:** keys only against valid evidence | Attack cases in the tests and the demo | one attack is accepted, or one valid request refused | 9 of 9 attacks refused | attacks by somebody outside the team |
| **Objective 2:** post-quantum signatures and key exchange | NIST's published test vectors; ECDAT's scan of LeakTrace | one vector differs, or one classical algorithm is found | passes | – |
| **Objective 3:** ECDAT at least as good as CBOMkit on neutral code | Comparison on code that neither tool was tuned on | see section 4 | **not shown.** On CBOMkit's own test files ECDAT finds less | **planned:** E3a |
| **Objective 4:** proofs grow with the logarithm of the log | Measurement up to 1,000,000 entries (E2) | a proof needs more than ⌈log₂ n⌉ hashes | **met:** 20 hashes (960 bytes) at 1,000,000 entries, checked in about 0.02 ms ([table](paper/generated/log_cost.md)) | – |
| **Objective 5:** false accusations below a limit fixed beforehand | The main claim above | as above | the limit is **1 in 1,000 per document**; the Validation Form still aims at 1 in 1,000,000 | Keshav decides which number the form names |

## 3. Testing LeakTrace as a forensic method
NIST's guidance of 2025 asks for three things: say what the method is for, measure how it performs under these conditions, and let somebody decide from the numbers whether that is good enough. One error rate alone is not enough, because "no answer" is neither right nor wrong.

**What it is for.** To say which recipient's copy a found text was made from. Not: who leaked it, or why.
Conditions: a document with personal copies, a tested language, 100 recipients or fewer, an honest witness, and enough places for the number of files ([COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md)).

**The whole table is reported, never only a hit rate:**

| What is true | Only leakers named | A leaker and an innocent person named | Only innocent people named | Nobody named |
|---|---|---|---|---|
| One recipient leaked | right | **wrong** | **wrong** | no answer |
| Two or three recipients mixed their copies | right, even if one is missing | **wrong** | **wrong** | no answer |
| No recipient leaked | – | – | **wrong** | right |

Files that could not be read are counted in a row of their own and are not left out.

**What we have so far** (E7, repeated on 1 January 2027; formative; photos, scans and recipients are simulated). 30 documents of 120 places, each read back in five ways: text, PDF, retyped, photo, scan.

| What is true | Judgements | Only leakers named | A leaker and an innocent person | Only innocent people | Nobody |
|---|---|---|---|---|---|
| One recipient leaked, file number 1 | 1,500 | 1,500 | 0 | 0 | 0 |
| One who first swapped a fifth of the places, number 1 | 1,500 | 1,439 | 0 | 0 | 61 |
| Two who mixed their copies, number 1 | 1,500 | 1,456 | 0 | 0 | 44 |
| No recipient leaked, number 1 | 1,500 | 0 | 0 | 0 | 1,500 |
| One recipient leaked, file number 1,111 | 1,500 | 1,500 | 0 | 0 | 0 |
| One who first swapped a fifth of the places, number 1,111 | 1,500 | 598 | 0 | 0 | 902 |
| Two who mixed their copies, number 1,111 | 1,500 | 216 | 0 | 0 | 1,284 |
| No recipient leaked, number 1,111 | 1,500 | 0 | 0 | 0 | 1,500 |

- These are 30 independent documents, not thousands. Even "always found" therefore only means a true rate of at least 88.6%, and "nobody innocent" alone would not show a rate below about 1 in 10 documents. The limit of 1 in 1,000 comes from the proof.
- **How much must a leaker change to escape?** With a tenth of the places swapped at least 99.3% are still found, with three tenths at most 27.7% as file number 1, with four tenths almost nobody. In none of these 36,000 judgements was anybody innocent named ([table](paper/generated/leak_strength.md)).
- All numbers of the earlier run came out exactly the same. Each document's result is in `leak_formats_documents.csv` and `leak_strength.csv`.

**Who decides.** The team reports the numbers. Whether they are good enough for a case is for the organisation or a court. LeakTrace's reports therefore say "a lead" and never "proof".

## 4. Testing ECDAT
The comparison so far ran on each tool's own test files, and each tool did better on its own. The plan for a fair one (E3a, **planned**):

1. **Code that neither tool was tuned on.** Projects are chosen by a written rule before anybody runs a tool, two or more per language, at fixed versions. A public set made for this seems to exist (SCANOSS crypto-benchmark, suite C: ten open-source programs). We know it only from a search result. First check its licence and its labels.
2. **The truth does not come from a scanner.** Two people label separately, without seeing tool output. Their agreement (Cohen's kappa) is reported before they settle differences.
3. **The first run counts.** ECDAT's version is fixed beforehand. Improvements made after looking at the misses get a second column, as in [ECDAT_VS_CBOMKIT.md](ECDAT_VS_CBOMKIT.md).
4. **Two ways of counting:** every call (occurrence) and every algorithm per program (component). Differences that only follow from what a tool counts as a find are listed apart.
5. **Precision and recall per language and per project,** because calls in one project resemble each other. Algorithms chosen while the program runs are a group of their own.
6. **Same items for both tools,** compared in pairs (exact McNemar test). If the better tool is right on 80% of the items where the two differ, they must differ on at least 23 items; at 60%, on 210. Items of one project are not independent, so these are the smallest numbers, not comfortable ones.
7. **Code without cryptography is included,** or false alarms cannot be counted.

**It fails if** ECDAT's recall or precision is below CBOMkit's and the interval of the difference excludes zero. "No difference seen" is not "equally good": then the interval is reported and nothing is claimed.

## 5. The test with real phones, screens and printers (E8, planned)
Other work on document marks photographs real screens at several distances and angles, not in one setting. Our photos and scans are simulated, so this is the most important missing experiment.

| | Plan |
|---|---|
| Independent unit | one document with its own marked copy, not a page and not a judgement |
| Number | 20 documents of 120 places (about 7,000 words, 14 pages each). If all leakers are found, the true rate is at least 83%; with 10 documents only 69%, with 30 it would be 88% |
| Ways | photo of a screen, photo of a print, print and scan: every document goes through all three, about 840 pages |
| Conditions | at least 3 phones, 2 screens, 2 printers; distance, angle and light in three steps each. Spread evenly over the documents by a list drawn **before** the first photo, so that no phone gets only the easy pages |
| What is measured | places lost and places misread per page; then the whole table of section 3 |
| Who | one person makes the copies and keeps the key, another photographs, a third runs the comparison without the key |
| Not left out | blurred and failed photos. Retakes only by a rule that was written down before |
| Pass marks (**proposal, Keshav decides before the first photo**) | scan: at least 18 of 20 single leakers found as file number 1. Photo: no pass mark, because there is no earlier value to set one from. Innocent people named: 0 in all ways |

E9 (people, [PERSONAL_TEST.md](PERSONAL_TEST.md)) comes after it and needs the ethics form first. With 5 to 10 people it can show problems, but no rates.

## 6. Rules for every experiment
1. **Written down first.** Question, pass mark, number of cases and analysis go into [EXPERIMENT_PLAN.md](paper/EXPERIMENT_PLAN.md), which is frozen with a date and a commit before the first summative run. Changes afterwards are listed there.
2. **The real independent unit is counted.** Ten judgements of one document are not ten documents. Intervals are calculated over documents (`clustered` in `scripts/paper_stats.py`).
3. **Every share has an interval, every comparison a size of the difference.** Random runs are repeated at least 10 times where a run is cheap, and never fewer than 3 times.
4. **Enough cases, calculated before:** `scripts/study_size.py`.
5. **A strong opponent.** The baseline is the best simple alternative, not a weak one: one strict rule for the whole search, a corrected rule with an honest count, CBOMkit for ECDAT.
6. **Development and test data stay apart.** What was used to improve the program is called a regression set.
7. **Everything is published:** script, seed, versions and the result of every document, failed ones too, so that others can recount it.
8. **Simulated results carry the red [SYNTHETIC] stamp** until real ones replace them.
9. **Bad results stay in.** That ECDAT finds less than CBOMkit is written down and stays there.

**For literature searches:** exact query, database, date, number of hits, what was opened, what was blocked. Each round also follows the references and the citations of the closest papers, because databases alone miss a part. A search never proves that something is new.

**What could still make our results wrong**

| Kind | Risk | What we do |
|---|---|---|
| Inside the experiment | The same team writes the program, the attack and the test | fixed plan, separate roles in E8, data public; an outside review is missing |
| Outside | Texts are American English from 1961 (Brown corpus), three kinds | the results of each document are published with its kind; other languages and real office documents are **planned** |
| Measure | "Found" could hide an innocent person named beside the leaker | the whole table of section 3 |
| Statistics | Few documents, many judgements | intervals over documents; number of cases calculated before |
| Assumption | The witness is honest | said in every claim; the paper says what a dishonest witness can do |

## 7. The survey behind this
**Question:** how do recent papers in our fields design and test such work, and what do we do differently?
**When and where:** 1 January 2027; a general web search, an index of arXiv and medical papers, OpenAlex and Crossref. Seven web searches with 21 queries, two searches in the paper index, and one round through the references and citations of four of our closest works (Kuribayashi and Funabiki, ZK-Trace, Charpentier et al., STAR).
**Chosen by:** method papers, benchmarks or official guidance, from 2021 on; older only where a method comes from. One reader, no second one.
**Not reached:** Scopus, Web of Science, Google Scholar, most full texts behind paywalls. The exact queries are at the end of this page.

### What others do, and what changes here
| What good work does | Seen in | We until now | Now |
|---|---|---|---|
| States objectives that can fail, and says which results are formative | Le 2026; Baskerville et al. 2026 | objectives in the form, no link to evidence | section 2 |
| Reports "no answer" and mixed results apart from right and wrong | Swofford et al. 2024, 2025 | a leaker named beside an innocent person counted as found | whole table, and the script counts it |
| Uses the right unit and shows uncertainty | Schloegel et al. 2024: of 150 papers on fuzzing, 63% had no statistical test and 73% no measure of uncertainty | 300 judgements from 30 documents without an interval | intervals over documents |
| Avoids tests that exist only in the laboratory | Arp et al. 2022, 30 papers on machine learning in security | photos simulated | said openly; E8 planned in detail |
| Tests marks on real devices under many conditions | Yakushev et al. 2022 | one simulated photo setting | conditions in section 5, **planned** |
| Measures how the strength of an attack changes the result | Liang et al. 2025 | one strength (a fifth of the places swapped) | 0 to 50% in steps of 10, done the same day (section 3) |
| Takes the truth from people or known code, not from a scanner | Näther and Hirsch 2026; Afrose et al. 2022; Schlichtig et al. 2022 | each tool's own test files | section 4, **planned** |
| Looks for what a detector misses by varying known cases step by step | Ami et al. 2022, 2026 | a fixed list of call forms | done on 2 January 2027: 217 input files, 49 ways to write a call ([results](ECDAT_VS_CBOMKIT.md#the-same-calls-written-in-many-ways)). The program itself is never damaged for a test |
| Publishes what is needed to repeat it | Olszewski et al. 2023 | scripts and seeds public, results only as sums | the result of every document is in the repository |
| Follows citations as well as databases | Wohlin et al. 2022; Rethlefsen et al. 2021 | mostly queries | one round done today, now a rule |

**Found on the way, for the novelty question:** two works make the *analysis of a study* checkable. PeQES enforces a registered analysis with trusted computing (Meißner et al. 2021; it cites STAR). Thibault et al. 2023 mention a data service that "publicly logs all analyses run".
Neither is about accusations. Both support the idea that counting matters. PeQES was read in full on 2 January 2027 and is cited in the paper; of Thibault et al. only extracts could be read ([NOVELTY.md](NOVELTY.md) §11.3).

### Sources
Weight: **A** shaped this method, **B** supports it. "Extracts" means parts of the full text. "Excerpts" means the abstract or the passages that a search showed.

| Weight | Work | Read | Link |
|---|---|---|---|
| A | Swofford et al. 2025, *Validation in Forensic Science*, NIST IR 8589 | extracts | [10.6028/NIST.IR.8589](https://doi.org/10.6028/NIST.IR.8589) |
| A | Swofford et al. 2024, *Inconclusive decisions and error rates in forensic science*, FSI: Synergy | extracts | [10.1016/j.fsisyn.2024.100472](https://doi.org/10.1016/j.fsisyn.2024.100472) |
| A | SWGDE 2026, *Best Practices for Research in Digital Forensics*, 26-F-001-1.0 | extracts | swgde.org |
| A | Arp et al. 2022, *Dos and Don'ts of Machine Learning in Computer Security*, USENIX Security | extracts | [arXiv 2010.09470](https://arxiv.org/abs/2010.09470) |
| A | Schloegel et al. 2024, *SoK: Prudent Evaluation Practices for Fuzzing*, IEEE S&P | extracts | [10.1109/SP54263.2024.00137](https://doi.org/10.1109/SP54263.2024.00137) |
| A | Le 2026, *Research Methodologies for Cybersecurity in Enterprise Environments*, preprint | extracts | [arXiv 2608.24850](https://arxiv.org/abs/2608.24850) |
| A | Näther and Hirsch 2026, *Hidden Ciphers and Where to Find Them* | extracts | [arXiv 2608.04857](https://arxiv.org/abs/2608.04857) |
| A | Peffers et al. 2007, *A Design Science Research Methodology for Information Systems Research*, JMIS (original source) | only through the works above | [10.2753/MIS0742-1222240302](https://doi.org/10.2753/MIS0742-1222240302) |
| B | Baskerville, Pries-Heje and Venable 2026, *MEDS: Methodology for Evaluation in Design Science*, EJIS | extracts | [10.1080/0960085X.2026.2627280](https://doi.org/10.1080/0960085X.2026.2627280) |
| B | Ami et al. 2022, *Why Crypto-detectors Fail*, IEEE S&P | excerpts | [10.1109/SP46214.2022.9833582](https://doi.org/10.1109/SP46214.2022.9833582) |
| B | Ami et al. 2026, *Mutation-based Evaluation of Cryptographic API Misuse Detectors*, ACM TOPS | excerpts | [10.1145/3796221](https://doi.org/10.1145/3796221) |
| B | Afrose et al. 2022, *Evaluation of Static Vulnerability Detection Tools With Java Cryptographic API Benchmarks*, IEEE TSE | excerpts | [10.1109/TSE.2022.3154717](https://doi.org/10.1109/TSE.2022.3154717) |
| B | Schlichtig et al. 2022, *CamBench*, preprint | excerpts | [arXiv 2204.06447](https://arxiv.org/abs/2204.06447) |
| B | SCANOSS, *crypto-benchmark*, public repository on GitHub | search result only | – |
| B | Liang et al. 2025, *Watermark under Fire*, Findings of EMNLP | excerpts | [10.18653/v1/2025.findings-emnlp.1148](https://doi.org/10.18653/v1/2025.findings-emnlp.1148) |
| B | Yakushev et al. 2022, *Docmarking: Real-Time Screen-Cam Robust Document Image Watermarking* | excerpts | [10.1109/ISPRAS57371.2022.10076265](https://doi.org/10.1109/ISPRAS57371.2022.10076265) |
| B | Olszewski et al. 2023, *"Get in Researchers; We're Measuring Reproducibility"*, ACM CCS | excerpts | [10.1145/3576915.3623130](https://doi.org/10.1145/3576915.3623130) |
| B | Wohlin et al. 2022, *Successful combination of database search and snowballing*, IST | excerpts | [10.1016/j.infsof.2022.106908](https://doi.org/10.1016/j.infsof.2022.106908) |
| B | Rethlefsen et al. 2021, *PRISMA-S*, Systematic Reviews | excerpts | [10.1186/s13643-020-01542-z](https://doi.org/10.1186/s13643-020-01542-z) |
| B | MacKinnon, Nielsen and Webb 2023, *Cluster-robust inference: A guide to empirical practice*, Journal of Econometrics | excerpts | [10.1016/j.jeconom.2022.04.001](https://doi.org/10.1016/j.jeconom.2022.04.001) |
| B | Dean and Pagano 2015, *Evaluating Confidence Interval Methods for Binomial Proportions in Clustered Surveys* (original source) | record only | [10.1093/jssam/smv024](https://doi.org/10.1093/jssam/smv024) |
| B | Meißner et al. 2021, *PeQES*, ACM SAC | in full (2 Jan 2027) | [10.1145/3412841.3441997](https://doi.org/10.1145/3412841.3441997) |
| B | Thibault et al. 2023, *Reducing bias in secondary data analysis via an Explore and Confirm Analysis Workflow*, Royal Society Open Science | extracts | [10.1098/rsos.230568](https://doi.org/10.1098/rsos.230568) |

Every record with a link was looked up on the same day (OpenAlex, Crossref, arXiv or the paper index) and exists with this title.

### Queries, 1 January 2027
- **Web search:** "pitfalls evaluation computer security research recommendations"; "SoK prudent evaluation practices fuzzing reproducibility"; "dos and don'ts machine learning computer security"; "CryptoAPI-Bench evaluation static crypto misuse detectors"; "CamBench cryptographic API misuse detection tool benchmark suite"; "CBOM cryptographic discovery tool evaluation precision recall"; "NIST digital investigation techniques scientific foundation review"; "forensic black-box study inconclusive error rate design"; "ISO 21043 forensic sciences likelihood ratio validation"; "watermark evaluation benchmark robustness false positive rate text"; "document watermarking print-scan print-camera evaluation real devices dataset"; "SoK watermarking evaluation methodology pitfalls"; "design science research cybersecurity artefact evaluation framework"; "FEDS framework evaluation design science"; "design science research methodology Peffers process model"; "PRISMA 2020 statement updated guideline reporting systematic reviews"; "snowballing systematic literature study software engineering successful combination"; "PRISMA-S search reporting extension"; "reproducibility machine learning security papers tier 1 study artifacts"; "artifact evaluation security conferences SoK reproducibility"; "preregistration computer security experiments".
- **Paper index:** "evaluating detectors when evidence units are not independent: cluster bootstrap, clustered confidence intervals, statistical pitfalls in evaluation"; "platform that binds data analysis to a preregistration so researchers cannot run hidden analyses (PeQES privacy-enhanced quantitative empirical studies)" (8 results).
- **References and citations (OpenAlex), titles only:** Kuribayashi and Funabiki 2019 (25 references, 12 citing works), ZK-Trace 2026 (39 and 1), Charpentier et al. 2011 (10 and 25 of 43), STAR 2019 (10 and 4). No title names a count of comparisons that an outsider can check.
- The number of hits of the web searches was not kept. From now on it is.
