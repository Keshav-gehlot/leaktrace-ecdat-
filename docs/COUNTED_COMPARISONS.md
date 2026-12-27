# Counted comparisons

**The paper's main claim, a candidate. No cryptographer has reviewed it, and only simulated people have used it.** Why it may be new, and what is not: [NOVELTY.md, sections 10 and 11](NOVELTY.md).

## The problem
Compare one found file with 100 personal copies, and a good rule names an innocent person once in 1,000 files. Compare 1,000 files with the same rule, and it is likely to happen. Whoever then shows
only the file that fitted has a convincing accusation against somebody who did nothing. **The error rate of one comparison says nothing if nobody knows how many there were.**

The accuser is usually the owner of the document and runs the software. So the count cannot be left to them.

## The idea
The server cannot compare alone. A witness drew the wordings, and only the witness knows them. That makes it possible to count:

1. The server reads the found file and sends the witness the wording at each place.
2. The witness gives this reading the document's **next number**, signs it, and names no result. There is none yet.
3. The server has to put the number into the log. The witness goes on only when it sees it there, under a state of the log that it signed itself.
4. Now the witness compares. **The later the number, the more has to fit.**
5. A match is shown with its number. Every earlier number stands in the log, also those where nothing fitted, and each holds the hash of the one before.

## What holds
| Property | Says | Basis |
|---|---|---|
| **The error covers the whole search** | With an honest witness, in at most 1 of 1,000 documents is anybody ever named whose copy was not used, alone or beside others, for **any** number of files, also if each file is made from all answers before and the accuser works with some recipients | counting proven, checked by Coq (`nobody_named`); the steps around it argued by hand: [PERSONAL_COPIES_PROOF.md](PERSONAL_COPIES_PROOF.md) |
| **Nobody can hide a try** | A match with number 40 means 40 comparisons. If one is missing, the check fails | the witness's signatures, the hash chain and the log |
| **An outsider can recount** | `leaktrace verify` needs the evidence package and the witness's key, not the server | points "Every comparison is counted" and "The match meets the rule" |

## The rule
| Number of the comparison | One person | Two people | Three people |
|---|---|---|---|
| 1 to 10 | 1 in 4,000,000 | 1 in 2^30 | 1 in 2^36 |
| 11 to 110 | 1 in 1,000,000,000 | 1 in 2^37 | 1 in 2^44 |
| the next 1,000, then 10,000, and so on | 16 times as strict each time | the same | the same |

"1 in so many" is the chance that somebody whose copy was not used passes by chance: alone, beside one other person, or beside two. In a group **everybody** has to pass, at places that the others cannot explain.
There are 100 people, 9,900 ways to stand beside one other and 485,100 beside two. Ten times as many files at a sixteenth of the chance each: the sum
stays finite. The first ten files take 0.826 of the allowed 1 in 1,000, all later ones together 0.107.

## What it costs, and what it brings
[SYNTHETIC] 1,000 documents, 100 simulated people, 100 places, nobody leaked (`scripts/search_experiment.py`, [all numbers](paper/generated/search_synthetic.md)):

| Files compared | One rule for every file: documents that name an innocent person | Counted |
|---|---|---|
| 1 | 0 | 0 |
| 10 | 7 | 0 |
| 100 | 70 | 0 |
| 1,000 | 490 | 0 |

The price is a longer document when many files were compared before (calculated; people who mix whole copies are always found from here on, one of two alone in 995 of 1,000 cases):

| Number of the comparison | Two people together | One of the two alone | Three together |
|---|---|---|---|
| 1 | 111 places | 160 | 379 |
| 11 | 144 | 211 | 480 |
| 1,111 | 179 | 263 | 584 |
| 111,111 | 214 | 311 | 687 |

Each comparison also needs a second round with the witness. What that takes in the running program: [measured](paper/generated/looks_cost.md). Whether leakers are still found after a PDF, a retyped text,
a simulated photo or scan: [measured](paper/generated/leak_formats.md).

## Why not simply one very strict rule?
It works, but only up to a number of hidden files that has to be guessed beforehand, and it costs the same from the first file on. Two people together need 141 places for 1,000 hidden files, 185 for a million and
273 for 10^12. If the number were known, a fixed rule would be slightly cheaper than counting. Nobody can know it: an owner who can compare alone tests many files, shows one, and looks exactly like somebody who compared one.
That is Proposition 1 of [the paper](paper/leaktrace.tex).

## What it does not do
- **Documents from before 26 December 2026** keep their rule for groups. For them the limit covers only reports in which nobody's copy was used, and somebody innocent can be named beside a leaker.
- **A witness that works with the server** can compare without giving a number. With 3 or 5 witnesses who draw, more than one of them, or more than two, would have to.
- **The reading is the server's word.** The witness counts what it is asked. Whether the wording really stood in the found file has to be checked with the file, which is in the evidence package.
- **The 1 in 1,000 is for each document.** Whoever has 1,000 documents must expect one wrong report among them.
- **Short documents run out.** With 32 places nobody can be named any more after about 110 files.
- **The draws are hidden only as long as ML-KEM holds.** This is not the property "sound after a later break".
- **A match shows whose copy was used, never who passed it on.** Rewriting the text removes the mark.
- Documents set up before 24 December 2026 keep their old rule: ten files, then no more.

Code: `src/leaktrace/looks.py` (numbers), `accusation.py` (`stage`, `Parameters.at`), `personal.py` (`witness_turn`), `verify.py`. Tests: `tests/test_looks.py`.
