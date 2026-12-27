# Personal copies: what is proven, and what is not

**No cryptographer has reviewed this.** The counting was checked by a proof checker (Coq 8.18). A program that accepts a proof is not a peer review:
it shows that the statements below follow from their assumptions, not that the assumptions are the right ones.

A match is a lead to a copy. **No proof here, and none that is possible, says who passed a copy on:** a copy can be stolen, lent or left open.

## In plain words

One document, at most 100 copies given out, **any number of found files compared**, one honest witness who draws the wordings:

| | What is proven | From how many places | About so many words |
|---|---|---|---|
| 1 | At most 1 document in 1,000 ever gets a report that names **anybody** whose copy was not used, alone or beside others, however many files are compared, also if the accuser works with some of the recipients | always (32 or more) | 1,800 |
| 2 | One person who leaks their copy is named, also if they change some places (table below) | 32 | 1,800 |
| 3 | Two people who mix their copies are **always** found: one of them alone, or both together | 111 | 6,300 |
| 4 | One of two people who mix their copies is named **alone** in at least 995 of 1,000 cases | 160 | 9,100 |
| 5 | Three people who mix their copies are **always** found: one, two or all three of them | 379 | 21,500 |

Lines 2 to 5 are for the first ten files. After them more has to fit: "The price of searching" below.

Lines 3 to 5 hold for *every* way of mixing, as long as the found copy is complete and says at each place what at least one of them received. Changing more is line 2 and
the section "What each change costs".

**What changed on 26 December 2026.** Until then a group was judged as a whole: at least one of the named copies was used, and the others might have had nothing to do with it. That let an accuser with one helper
among the recipients get an innocent person named beside this helper in 8 to 13 of 100 documents within ten files, and in more than 9 of 10 within 1,000 (`scripts/beside_experiment.py`). Now everybody in a report has
to explain places that the others cannot. The price is more places: 111 instead of 83 for two people, 379 instead of 204 for three. Documents that were set up before keep the rule that stands in their log, and
a group has to meet both. For them a report about several people still says nothing for certain about any single one.

A place is a word, number or date that can be written in two ways. The word counts assume 17.6 places per 1,000 words, the average of the measured English texts.

## The rule

- **Draw.** For each person and each place the witness throws a fair coin: first or second wording. The hash of the draw is in the log before the person gets the copy.
- **One person.** Over the places that can be read: matches minus mismatches. The person is named if this is above the limit *z*(*n*) for *n* places.
- **Two or three people**, only if nobody is named alone. Everybody in the group is tested. For one of them, take the places where all the *others* received something else than the file says: *k* of
  them can be read, and at *s* of these this person did not receive it either. The person passes if *D* · (C(*k*,0) + … + C(*k*,*s*)) ≤ 2^*k*, with *D* = 2^30 for two people and 2^36 for three. Without any *s*
  that takes 30 places of one's own for two people and 36 for three. The group is reported if **everybody** in it passes: the smallest such group, and of those of one size the one that fits best.
- **The number of the comparison.** That holds for the first ten files. For the next 100 the last formula decides for one person too, with *D* = 10^9 for one, 2^37 for two and 2^44 for three; for the next
  1,000 *D* is 16 times as large, for the next 10,000 again, and so on. The witness signs the number, and the number is in the log, before there is a result: [COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md).
- **Used draws.** After a person was named, their draw is never compared with another file. After a group was reported, no draw of that document that existed then is.

The limits and all numbers *D* are in the log before the first copy is given out. The witness refuses a weaker rule and counts the copies and the files itself.

## The statements the checker accepted

`proofs/PersonalCopies.v` has the general theorems, `proofs/Numbers.v` puts in the program's numbers from `proofs/Limits.v`, `proofs/Named.v` protects everybody who is named, and `proofs/Found.v` says who is still found. Probabilities are counts there: every
draw is equally likely, so "at most 1 in *D*" reads *D* · (draws where it happens) ≤ (all draws). Nothing rests on an axiom or a gap; `Print Assumptions` prints
"Closed under the global context" for all nine.

1. **`nobody_named`.** Take any number of people whose copies the attacker does *not* hold, up to 100, each of them alone, beside every other person and beside every two others. The attacker may know the copies of
   those others. Before the first file each program may tell the attacker one yes or no that depends in any way on its draw. The attacker then makes any number of files, one after the other, each from everything
   answered before, also answers that name people it works with. In at most 1 of 1,000 draws is anybody of the first ever named. (`wrong_report` is the older statement for the rule from before 26 December 2026: it counts
   a report as wrong only if none of the named copies was used.)
2. **`one_named`.** A file made from one person's copy names them if fewer than *n* − *z*(*n*) points were lost to changes.
3. **`one_of_two`, `two_named`.** Whatever two people choose, their two scores add up to twice the number of places where both received the same. One of them has at
   least that number. From 160 places on it is above the limit in at least 995 of 1,000 draws.
4. **`two_always`, `three_always`.** Whoever is not named alone differs from the file at 30 places or more if the text has 111, and at 141 or more if it has 379. Two people: at each place where one is wrong, the other
   explains the file, so both explain at least 30 places that the other cannot, without a slip. Three people: if each explains 36 places alone, all three pass. If one explains 35 or fewer, these are the only
   places where the other two are both wrong, and 35 slips among 141 places are no accident, so these two are named together. No chance is involved: this holds for every draw. That 111 and 379 are the *smallest*
   lengths was calculated, not proven. (`pair_reported` and `three_reported` are the older statements for the older rule.)

**Why the first one holds.** Take one innocent person, the others in the group with their copies known, and one file that was chosen without knowing this person's draw. Which places are looked at is then fixed, and at each
of them the person's wording is one of the two with equal chance: a fair coin (`one_test`). The rule is built so that so many fair coins pass at most once in *D*. The yes or no of the person's program doubles this at most.
As long as nobody innocent was named, every answer is something the attacker could have worked out itself, so making files one after the other brings no more than a list fixed beforehand
(`answers_do_not_help`). Then add up over all people, all choices of others and the first ten files:

- alone: 100 · 10 · 2 / 4,000,000 = 1/2,000
- beside one other: 100 · 99 · 10 · 2 / 2^30 = 0.18 in 1,000
- beside two others: 100 · 4,851 · 10 · 2 / 2^36 = 0.14 in 1,000

Together 0.826 in 1,000. The later files come in blocks of 100, 1,000, 10,000 and so on, and each block is 16 times as strict as the one before (`game_blocks`). So they count together like
100 · (1 + 10/16 + (10/16)^2 + …) = 800/3 files under the first of these rules, which makes 0.106 in 1,000. **All files, without an end: 0.932 in 1,000.**

## What each change costs

A place that says what none of them received costs at most 2 points, a place left out 1 (`change_costs`). One person is therefore still named with this many places changed:

| Places | about so many words | Limit | One person: changed places allowed | Two people: one of them alone | alone or as a pair | Three people |
|---|---|---|---|---|---|---|
| 32 | 1,800 | 26 | 2 | 0.0% | 0.0% | not promised |
| 50 | 2,800 | 34 | 7 | 0.3% | 0.3% | not promised |
| 83 | 4,700 | 45 | 18 | 19.0% | 19.0% | not promised |
| 100 | 5,700 | 50 | 24 | 46.0% | 46.0% | not promised |
| 111 | 6,300 | 52 | 29 | 71.5% | always | not promised |
| 160 | 9,100 | 63 | 48 | 99.6% | always | not promised |
| 300 | 17,000 | 87 | 106 | all but 1 in a million | always | not promised |
| 379 | 21,500 | 98 | 140 | all but 1 in a million | always | always |
| 500 | 28,400 | 112 | 193 | all but 1 in a million | always | always |

The columns for two and three people are guaranteed minimums for the way of mixing that is best for the leakers, without further changes. Below 379 places three people can escape on purpose: in the cleverest way
we know, 13 of 1,000 simulated threes were found with 300 places and 659 with 350. For groups that also swap other places nothing is proven; the simulation shows it gets worse (below).

## The price of searching

Places from which one person is found, two and three who mix whole copies are always found, and one of two alone is found in 995 of 1,000 cases, by the number of the comparison. Calculated from the rule, not
proven in Coq except for the first line:

| Number | One person, nothing changed | Two people: together | one of them alone | Three people |
|---|---|---|---|---|
| 1 to 10 | 32 | 111 | 160 | 379 |
| 11 | 32 | 144 | 211 | 480 |
| 111 | 34 | 161 | 237 | 531 |
| 1,111 | 38 | 179 | 263 | 584 |
| 11,111 | 42 | 196 | 288 | 634 |
| 111,111 | 46 | 214 | 311 | 687 |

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
- **A group's draws stay closed.** Opening them would show what each of these people received. An outsider can check the witness's signature, the number of the comparison, the rule and which commitments the
  report is about, but not that the draws really fit. For a person named alone the draw is opened and an outsider can check that too.

## Simulation, to compare

[SYNTHETIC] 100 simulated people for each document, 200 documents for each line, from `scripts/personal_proof.py`. Simulated people are not real people.

| People who mix | Places | How | Named alone | Reported as a group | Not found |
|---|---|---|---|---|---|
| 2 | 111 | by chance | 179 | 21 | 0 |
| 2 | 111 | a part from each | 181 | 19 | 0 |
| 2 | 111 | by chance, and 5% of all places swapped | 134 | 0 | 66 |
| 2 | 111 | by chance, and 10% of all places swapped | 85 | 0 | 115 |
| 2 | 160 | by chance, and 5% of all places swapped | 197 | 1 | 2 |
| 2 | 160 | by chance, and 10% of all places swapped | 175 | 0 | 25 |
| 3 | 379 | what the fewest received | 0 | 200 | 0 |
| 3 | 379 | always the second wording | 165 | 35 | 0 |
| 3 | 379 | by chance, and 5% of all places swapped | 197 | 0 | 3 |
| 3 | 379 | by chance, and 10% of all places swapped | 184 | 0 | 16 |

The other ten lines found all 200. In 0 of 4,000 documents was somebody reported although no named copy was used, and nobody innocent stood beside a leaker.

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
(IEEE TIFS 7(4), 2012, doi:10.1109/TIFS.2012.2195655); the second test of each member, given the others, is their idea too. Only their bibliographic data were checked for this page; the papers were not read in full. Whether the exact limits for so few people are published somewhere was not searched.

## Questions for a reviewer

1. Does the model in `game` leave out anything the server sees? Steps 1 to 4 above are the candidates.
2. Does the test in `nobody_named` look only at places that are fixed before the innocent person's draw is known, in the program as well as in the proof?
3. Is one yes or no per person really all that leaks when a person's program refuses, and are the answers in `search` all that the server gets?
4. A shorter code for three people: a varying bias needs about 800 places with single scores by our estimate. Would a joint decoder with a hidden bias need fewer than 379?
