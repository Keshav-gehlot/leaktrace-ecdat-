# Personal copies: what was measured

**Experimental and off by default. No cryptographer has reviewed any of this. A fit is a lead to one person's copy, never proof of who leaked it.**
How to use them: [INSTALL.md, section 12](INSTALL.md). What is proven: [PERSONAL_COPIES_PROOF.md](PERSONAL_COPIES_PROOF.md). Code: `src/leaktrace/wording.py`, `personal.py`, `accusation.py`.

Each person gets the document in a wording of their own, for example "for instance" where another copy says "for example". A witness
draws the wordings, so the server does not know them.

## How many places a text has

Measured on 23 and 24 December 2026 with `scripts/personal_experiment.py` on public texts nobody made for LeakTrace (Brown corpus). A place
is a word, date, number or percentage that can be written in two ways. These are the program's suggestions. An owner will take some
out, so count on fewer.

| Texts | words | suggested places | places per 1,000 words |
|---|---|---|---|
| government | 63,601 | 1,154 | 18.1 |
| scholarly | 165,342 | 3,245 | 19.6 |
| press | 90,745 | 1,383 | 15.2 |

## Does a found copy lead to somebody?

[SYNTHETIC] The texts are real, the 20 people for each document are simulated, and so is what they did with their copies. Each number is how often
somebody who leaked was reported in 100 simulated leaks. In brackets: how many of these reports named two or three people together.

| What was leaked | 50 places | 111 places | 160 places | 300 places | 379 places | places not read |
|---|---|---|---|---|---|---|
| one person, whole copy | 100 (0) | 100 (0) | 100 (0) | 100 (0) | 100 (0) | 0% |
| one person, retyped with mistakes | 100 (0) | 100 (0) | 100 (0) | 100 (0) | 100 (0) | 1% |
| one person, half of the text | 64 (0) | 96 (0) | 100 (0) | 100 (0) | 100 (0) | 40% |
| one person, one place in five swapped | 19 (0) | 96 (0) | 100 (0) | 100 (0) | 100 (0) | 0% |
| two people, each place by chance | 6 (0) | 99 (9) | 100 (0) | 100 (0) | 100 (0) | 0% |
| two people, first half and second half | 5 (0) | 100 (13) | 100 (0) | 100 (0) | 100 (0) | 0% |
| two people, retyped with mistakes | 11 (0) | 99 (10) | 100 (0) | 100 (0) | 100 (0) | 1% |
| three people, each place by chance | 1 (0) | 19 (0) | 51 (0) | 100 (0) | 100 (0) | 0% |
| three people, what the fewest received | 0 (0) | 0 (0) | 46 (46) | 100 (100) | 100 (100) | 0% |
| three people, retyped with mistakes | 0 (0) | 0 (0) | 41 (41) | 100 (100) | 100 (100) | 1% |

In none of these 5,000 documents was anybody reported unless a named copy was really used. Nobody innocent stood beside a leaker either. (Measured on 26 December 2026 with the stricter rule of that day; with the rule before it that happened in 4 of 5,000 documents, and far more often when an accuser tried.)

**In short**, for one witness and ordinary English:
- from **111 places**, about 6,300 words, two people who mix their copies are found, sometimes only together;
- from **160 places**, about 9,100 words, one of the two is found alone;
- from **379 places**, about 21,500 words, three people who mix their copies are found, however they mix. If they do not plan it, 300 were enough in this simulation.

The administrator sees these limits while choosing the places. That they hold for *every* way of mixing is proven: [PERSONAL_COPIES_PROOF.md](PERSONAL_COPIES_PROOF.md).
There it also says what was checked by a machine, what only by hand, and what a reviewer should look at first.

## What a report means

- **One name:** the copy given to this person was used. It does not say who passed it on.
- **Two or three names:** the file mixes these copies, and each of them explains places that the others cannot. By chance, somebody whose copy was not used is named in at most 1 of 1,000 documents, as long as the witness is honest.
  Documents set up before 26 December 2026 have an older rule: there the others may have nothing to do with it.
- **The number of the comparison:** the witness numbers every file before there is a result, also those where nothing fits. The later the number, the more has to fit, so that searching long does not make
  an innocent person fit ([COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md)). The places above are for the first ten files.
- **Not compared:** an earlier file already told the server something about that copy, so a fit now would prove nothing.

## What still defeats it

- **Rewriting** the text. The list of word pairs is public, so one person can also swap wordings at random. Up to a limit that does not help them: at 100 places a single person is still found with
  24 of them changed.
- **Four or more people** who mix their copies.
- **A short text**, or a short part of a long one.
- **The server together with the one witness** that draws: they can make up a fit. With 3 or 5 witnesses that draw, they need more than one of them. But then every witness needs its own places, and
  people who mix their copies may stay unnoticed.

**Not done:** a review by a cryptographer, and a test with real people. How to do the second: [PERSONAL_TEST.md](PERSONAL_TEST.md).

The longer description of the protocol is in [paper/EMBEDDING_PROTOCOL.md](paper/EMBEDDING_PROTOCOL.md), direction 5. Personal copies are a weaker variant of it: the draw travels under ML-KEM, so they are
**not** forward non-frameable.
