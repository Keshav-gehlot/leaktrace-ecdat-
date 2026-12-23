# Personal copies: what was measured, what is argued, and what a reviewer should check

**Experimental and off by default. No cryptographer has reviewed any of this. A fit is a lead to one person's copy, never proof of who leaked it.**
How to use them: [INSTALL.md, section 12](INSTALL.md). Code: `src/leaktrace/wording.py`, `personal.py`, `accusation.py`.

Each person gets the document in a wording of their own, for example "for instance" where another copy says "for example". A witness
draws the wordings, so the server does not know them.

## How many places a text has

Measured on 23 December 2026 with `scripts/personal_experiment.py` on public texts nobody made for LeakTrace (Brown corpus). A place
is a word, date, number or percentage that can be written in two ways. These are the program's suggestions. An owner will take some
out, so count on fewer.

| Texts | words | suggested places | places per 1,000 words |
|---|---|---|---|
| government | 63,601 | 1,154 | 18.1 |
| scholarly | 165,342 | 3,245 | 19.6 |
| press | 90,745 | 1,383 | 15.2 |

## Does a found copy lead to somebody?

[SYNTHETIC] The texts are real, the 20 people for each document are simulated, and so is what they did with their copies. Each number is how often
somebody who leaked was named, in 100 simulated leaks.

| What was leaked | 64 places | 100 places | 176 places | 256 places | places not read |
|---|---|---|---|---|---|
| one person, whole copy | 100 of 100 | 100 of 100 | 100 of 100 | 100 of 100 | 0% |
| one person, retyped with mistakes | 100 of 100 | 100 of 100 | 100 of 100 | 100 of 100 | 1% |
| one person, half of the text | 44 of 100 | 84 of 100 | 99 of 100 | 100 of 100 | 41% |
| two people, each place by chance | 16 of 100 | 65 of 100 | 100 of 100 | 100 of 100 | 0% |
| two people, first half and second half | 11 of 100 | 63 of 100 | 100 of 100 | 100 of 100 | 0% |
| two people, retyped with mistakes | 17 of 100 | 68 of 100 | 100 of 100 | 100 of 100 | 1% |

Innocent people named: 0 of 44,400. The calculated limit below is what protects them, not this count.

**In short:** from 176 places on, about 10,000 words of ordinary English, one of two people who compare their copies and mix them is still
found. The administrator sees this limit while choosing the places.

## What still defeats it

- **Rewriting** the sentences, or swapping the wordings again: the list of word pairs is public. One person alone can do that.
- **Three or more people** who mix their copies. The rule makes no promise for them.
- **A short text**, or a short part of a long one.
- **The server together with the one witness** that draws: they can make up a fit. With 3 or 5 witnesses that draw, they need more than one of them,
  but then every witness needs 176 places of its own and the promise for two leakers is not made.

## The claims, for a reviewer

Notation: *n* places; every person's draw is *n* independent fair bits, committed to in the log before the document is given out; *f* is what a found copy
says, with "not readable" allowed. A match scores +1, a mismatch −1, an unreadable place 0. *Z* is the threshold, fixed in the log before the first copy.

1. **An innocent person is named with probability at most 0.001 for each document.** At most 100 copies are given out and 10 files compared; the witness counts both itself. For
   one draw and one file chosen without knowledge of it, the score is a sum of at most *n* fair ±1 values. A Chernoff bound on that, times 2 · 100 · 10, is kept
   below 0.001 by the choice of *Z* (`accusation.threshold_for`, `false_accusation_bound`).
2. **One of two people who mix their copies is named with probability at least 0.995 from 176 places on**, whatever they choose at each place, if the whole text is found. Where both
   received the same wording, both score +1. Where they differ, one scores +1 and the other −1. The two scores add up to twice the number of places
   where they received the same, so one of them has at least that number, and it is binomial(*n*, ½) (`accusation.one_of_two`, exact sum).
3. **The server alone learns no draw** before a fit, as long as ML-KEM holds and the person's computer knows the real witness.

**Please try to break these assumptions:**
- Is what the server and the leakers choose really independent of an innocent person's draw? The server sees who asked and when, the commitments, the masked keys, and
  whether each comparison gave a fit.
- Can the server choose the places, the rule or the order of answers so that it learns bits of a draw? The witness fixes one rule for each document and refuses a weaker one.
- Is the factor 2 for "the person reports whether opening worked" enough?
- Claim 2 needs that a found copy holds only wordings that one of the two received. How badly does it fail when they also swap a share of the other places?
- Is the opening of a fitting draw enough for an outsider to check the result with only the log?

The longer description of the protocol is in [paper/EMBEDDING_PROTOCOL.md](paper/EMBEDDING_PROTOCOL.md), direction 5. Personal copies are a weaker variant of it: the draw travels under ML-KEM, so they are
**not** forward non-frameable.
