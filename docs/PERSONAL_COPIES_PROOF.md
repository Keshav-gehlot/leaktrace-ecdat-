# Personal copies: what is proven, and what is not

**No cryptographer has reviewed this.** The counting was checked by a proof checker (Coq 8.18). A program that accepts a proof is not a peer review:
it shows that the statements below follow from their assumptions, not that the assumptions are the right ones.

A match is a lead to a copy. **No proof here, and none that is possible, says who passed a copy on:** a copy can be stolen, lent or left open.

## In plain words

One document, at most 100 copies given out, **any number of found files compared**, one witness who draws the wordings:

| | What is proven | From how many places | About so many words |
|---|---|---|---|
| 1 | At most 1 document in 1,000 ever gets a report in which **nobody's** copy was really used, however many files are compared | always (32 or more) | 1,800 |
| 2 | One person who leaks their copy is named, also if they change some places (table below) | 32 | 1,800 |
| 3 | Two people who mix their copies are reported **together** in at least 995 of 1,000 cases | 83 | 4,700 |
| 4 | One of two people who mix their copies is named **alone** in at least 995 of 1,000 cases | 160 | 9,100 |
| 5 | Three people who mix their copies are reported **together** in at least 995 of 1,000 cases | 204 | 11,600 |

Lines 2 to 5 are for the first ten files. After them more has to fit: "The price of searching" below.

Lines 3 to 5 hold for *every* way of mixing, as long as the found copy is complete and says at each place what at least one of them received. Changing more is line 2 and
the section "What each change costs".

**"Together" means: at least one of these copies was used. The others may have nothing to do with it.** Line 1 counts a report as wrong only if none
of the named copies was used. An innocent person can therefore stand beside a leaker in a report: 4 times in 5,000 simulated documents
(docs/PERSONAL_COPIES.md).

**With an accuser who tries, it is far more often** (25 Dec 2026, `scripts/beside_experiment.py`). In those 5,000 documents nobody aimed at it. An accuser who works with one recipient, and changes that copy just
enough, gets an innocent person named beside this helper in 8 to 13 of 100 documents within ten files, and in more than 9 of 10 within 1,000. `proofs/Named.v` proves a stricter rule that limits this to 1 in 1,000: everybody
in a report has to explain places that the others cannot. **The program does not use that rule yet.** Until it does, a report about two or three people says nothing about any single one of them.

A place is a word, number or date that can be written in two ways. The word counts assume 17.6 places per 1,000 words, the average of the measured English texts.

## The rule

- **Draw.** For each person and each place the witness throws a fair coin: first or second wording. The hash of the draw is in the log before the person gets the copy.
- **One person.** Over the places that can be read: matches minus mismatches. The person is named if this is above the limit *z*(*n*) for *n* places.
- **Two or three people**, only if nobody is named alone. Take the places where all of them received the same wording: *k* can be read, *s* of them say something
  else. The group is reported if *D* · (C(*k*,0) + … + C(*k*,*s*)) ≤ 2^*k*, with *D* = 2^30 for two people and 2^36 for three. Without any *s*
  that takes 30 places alike for two people and 36 for three. The smallest group that meets the rule is reported, and of those of one size the one that fits best.
- **The number of the comparison.** That holds for the first ten files. For the next 100 the last formula decides for one person too, with *D* = 10^9 for one, 2^37 for two and 2^44 for three; for the next
  1,000 *D* is 16 times as large, for the next 10,000 again, and so on. The witness signs the number, and the number is in the log, before there is a result: [COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md).
- **Used draws.** After a person was named, their draw is never compared with another file. After a group was reported, no draw of that document that existed then is.

The limits and all numbers *D* are in the log before the first copy is given out. The witness refuses a weaker rule and counts the copies and the files itself.

## The statements the checker accepted

`proofs/PersonalCopies.v` has the general theorems, `proofs/Numbers.v` puts in the program's numbers from `proofs/Limits.v`. Probabilities are counts there: every
draw is equally likely, so "at most 1 in *D*" reads *D* · (draws where it happens) ≤ (all draws). Nothing rests on an axiom or a gap; `Print Assumptions` prints
"Closed under the global context" for all six.

1. **`wrong_report`.** Take any number of people whose copies the attacker does *not* hold, up to 100, with all their pairs and threes. Before the first file each of their
   programs may tell the attacker one yes or no that depends in any way on their draw. The attacker then makes any number of files, one after the other, each from everything answered before,
   also answers that name people it works with. In at most 1 of 1,000 draws is anybody of the others ever reported, alone or in a group made only of them.
2. **`one_named`.** A file made from one person's copy names them if fewer than *n* − *z*(*n*) points were lost to changes.
3. **`one_of_two`, `two_named`.** Whatever two people choose, their two scores add up to twice the number of places where both received the same. One of them has at
   least that number. From 160 places on it is above the limit in at least 995 of 1,000 draws.
4. **`pair_reported`, `three_reported`.** Where all of them received the same, the file can say nothing else, so there is no mismatch. 83 and 204 places are the
   smallest lengths where 30 and 36 such places come together in at least 995 of 1,000 draws. That these are the *smallest* was calculated, not proven.

**Why the first one holds.** Take one group and one file that was chosen without knowing their draws. At each place where all of them received the same, that wording is one of the two with equal
chance, so each readable one is a fair coin (`rare`). The rule is built so that so many fair coins pass at most once in *D*. The yes or no from each of *g* people multiplies
this by at most 2^*g* (`one_group`): sum over all answers they could have given. As long as nobody innocent was reported, every answer is something the attacker could have worked out itself, so
making files one after the other brings no more than a list fixed beforehand (`answers_do_not_help`). Then add up over all groups and the first ten files:

- alone: 100 · 10 · 2 / 4,000,000 = 1/2,000
- pairs: 4,950 · 10 · 4 / 2^30 = 0.18 in 1,000
- threes: 161,700 · 10 · 8 / 2^36 = 0.19 in 1,000

Together 0.873 in 1,000. The later files come in blocks of 100, 1,000, 10,000 and so on, and each block is 16 times as strict as the one before (`game_blocks`). So they count together like
100 · (1 + 10/16 + (10/16)^2 + …) = 800/3 files under the first of these rules, which makes 0.111 in 1,000. **All files, without an end: 0.984 in 1,000.**

## What each change costs

A place that says what none of them received costs at most 2 points, a place left out 1 (`change_costs`). One person is therefore still named with this many places changed:

| Places | about so many words | Limit | One person: changed places allowed | Two people: found alone | as a pair | Three: found as a group |
|---|---|---|---|---|---|---|
| 32 | 1,800 | 26 | 2 | 0.0% | 0.0% | 0.0% |
| 50 | 2,800 | 34 | 7 | 0.3% | 10.1% | 0.0% |
| 83 | 4,700 | 45 | 18 | 19.0% | 99.6% | 0.0% |
| 100 | 5,700 | 50 | 24 | 46.0% | 100.0% | 0.9% |
| 160 | 9,100 | 63 | 48 | 99.6% | all but 1 in a million | 79.3% |
| 204 | 11,600 | 72 | 65 | 100.0% | all but 1 in a million | 99.5% |
| 300 | 17,000 | 87 | 106 | all but 1 in a million | all but 1 in a million | all but 1 in a million |
| 500 | 28,400 | 112 | 193 | all but 1 in a million | all but 1 in a million | all but 1 in a million |

The columns for two and three people are guaranteed minimums for the way of mixing that is best for the leakers, without further changes. For groups that also swap other places nothing is proven; the
simulation shows it gets worse fast (below).

## The price of searching

Places from which people are found in 995 of 1,000 cases, by the number of the comparison. Calculated from the rule, not proven in Coq except for the first line:

| Number | One person, nothing changed | Two people: together | one of them alone | Three people |
|---|---|---|---|---|
| 1 to 10 | 32 | 83 | 160 | 204 |
| 11 | 32 | 99 | 206 | 242 |
| 111 | 34 | 108 | 234 | 260 |
| 1,111 | 38 | 117 | 260 | 279 |
| 11,111 | 42 | 126 | 283 | 297 |
| 111,111 | 46 | 135 | 306 | 316 |

## What the checker did not check

These steps are argued by hand. A mistake here would not be noticed by Coq, so a reviewer should start here.

1. **The attacker learns nothing about a draw except those answers.** The draw reaches the person through the server under ML-KEM-1024, HKDF and AES-256-GCM, and a salted SHA-384 hash of it is in the log.
   As long as these hold, the server cannot tell it from a random one. This adds the chance of breaking them, which is not in the 1/1,000. Whoever records the traffic and
   breaks ML-KEM later knows the draws, so nothing here may be called forward non-frameable.
2. **One yes or no.** The server sees whether a person's program could open what it was sent. The proof allows any yes or no. Timing or a different error would tell more; nobody has looked for that.
3. **What an answer tells.** That answers about the attacker's own people do not help is proven now. By hand remains: such an answer really depends only on the file, because the group comparison is not made
   when somebody fits alone. A report about a group says a little about everybody, because it says that no other group fitted better. That is why all draws are then retired; in the proof the game ends there.
   People who get their copy later have new draws, and all files and copies still count.
4. **The witness keeps its memory.** The count and the retired draws are in its state file. A witness set back to an old copy of that file would give a number a second time. Two different signed looks with
   one number show that, if both reached somebody outside.
5. **The program does what the statements say.** `tests/test_personal_proof.py` compares them: the limits are the same, the scores are the same on random cases, and for texts of 4 and 7 places
   every possible draw was tried. That is testing, not proof.
6. **The coins are fair.** They come from the operating system's random numbers.

With **3 or 5 witnesses** who each draw a part, only people alone are compared, with limits for the full 1/1,000. The limits were checked too (`limits3_checked`,
`limits5_checked`); the step from there to the whole protocol is argued in [paper/EMBEDDING_PROTOCOL.md](paper/EMBEDDING_PROTOCOL.md) and not checked.

## What stays impossible

- **Rewriting the whole text.** If the found text does not depend on which wording was received, no method that uses only the wording can tell people apart. Whoever knows the word list and
  throws a coin at every place reaches the same.
- **Four or more people** who mix their copies. Nobody may be found. Line 1 still protects everybody whose copy was not used.
- **Who did it.** The proof ends at the copy.
- **The server together with the only witness.** They know the draws and can make up a fit. More witnesses help against that, but then no groups are found.
- **A group's draws stay closed.** Opening them would expose people who may be innocent. An outsider can check the witness's signature, the number of the comparison, the rule and which commitments the
  report is about, but not that the draws really fit. For a person named alone the draw is opened and an outsider can check that too.

## Simulation, to compare

[SYNTHETIC] 100 simulated people for each document, 200 documents for each line, from `scripts/personal_proof.py`. Simulated people are not real people.

| People who mix | Places | How | Named alone | Reported as a group | Not found |
|---|---|---|---|---|---|
| 2 | 83 | by chance | 111 | 89 | 0 |
| 2 | 83 | a part from each | 86 | 113 | 1 |
| 2 | 83 | by chance, and 5% of all places swapped | 55 | 68 | 77 |
| 2 | 83 | by chance, and 10% of all places swapped | 27 | 21 | 152 |
| 2 | 160 | by chance | 200 | 0 | 0 |
| 2 | 160 | by chance, and 10% of all places swapped | 175 | 23 | 2 |
| 3 | 204 | by chance | 159 | 41 | 0 |
| 3 | 204 | what the fewest received | 0 | 200 | 0 |
| 3 | 204 | a part from each | 152 | 47 | 1 |
| 3 | 204 | by chance, and 5% of all places swapped | 94 | 82 | 24 |
| 3 | 204 | by chance, and 10% of all places swapped | 42 | 74 | 84 |

The other nine lines found all 200. In 0 of 4,000 documents was somebody reported although no named copy was used; the proof allows 4 on average.
In 3 documents of the last line somebody who had nothing to do with it stood beside a leaker.

## Check it yourself

```bash
sudo apt install coq
python scripts/personal_proof.py
```

It takes about four minutes and 0.8 GB of memory: Coq reads the proofs, the numbers are calculated a second time without the program's own functions, and the simulation runs. GitHub does
the same for every push. To see it work with real people: [PERSONAL_TEST.md](PERSONAL_TEST.md).

## Where the ideas come from

**The counting itself is not claimed as new.** What may be new is that the accuser cannot hide the number of comparisons and that the limit covers all of them ([NOVELTY.md, section 10](NOVELTY.md)). Getting stricter
with each test so that all of them stay within one error rate is known from statistics (Tian and Ramdas 2021, doi:10.1177/0962280220983381). That mixed copies can only contain what one of the leakers had is the marking assumption of Boneh and Shaw (IEEE Trans. Inf. Theory 44(5), 1998,
doi:10.1109/18.705568). Judging groups of people instead of single ones is joint decoding: Amiri and Tardos (SODA 2009, doi:10.1137/1.9781611973068.38), and in practice Meerwald and Furon
(IEEE TIFS 7(4), 2012, doi:10.1109/TIFS.2012.2195655). Only their bibliographic data were checked for this page; the papers were not read in full. Whether the exact limits for so few people are published somewhere was not searched.

## Questions for a reviewer

1. Does the model in `game` leave out anything the server sees? Steps 1 to 4 above are the candidates.
2. Is it right to call a report wrong only if *none* of the named copies was used? What would a report need to say so that no innocent person is harmed by standing in it?
3. Is one yes or no per person really all that leaks when a person's program refuses, and are the answers in `search` all that the server gets?
4. A shorter code for three people: a varying bias needs about 800 places with single scores by our estimate. Would a joint decoder with a hidden bias need fewer than 204?
