# Supervisor review: LeakTrace

A paper should not be submitted until a person outside the drafting process has read it. In-project AI reviews do not count; they are labelled as AI readings. Most top groups require the supervisor or PI to read a paper before submission.

## When to send
Send only when **all** of these are true:
- the full (≤11-page) and condensed (six-page, IEEE WIFS) PDFs build;
- no placeholder, no `[CITATION NEEDED]`, and no unrun experiment remains;
- every row of `SUBMISSION_CHECKLIST.md` (or the checklist in this folder) is ticked, except "supervisor read";
- the author list and order are decided by Keshav (the nightly runs never change it).

The nightly research run raises **⚠ ACTION: supervisor review ready** when a paper reaches this point.

## What to send
1. The full PDF and the condensed PDF.
2. `NOVELTY.md`: the claim, the closest prior work, and the kill criterion.
3. `ETHICS_AND_INTEGRITY.md` and `LEGAL_NOTES.md`.
4. The repository link, so results can be checked against code.
5. The review form below.

## Review form (for the supervisor)
| # | Question | Answer / comments |
|---|---|---|
| 1 | Is the main claim new? Is any closer prior work missing? | |
| 2 | Does every claim stay within the evidence shown (numbers, figures, wording such as "first" or "proves")? | |
| 3 | Is the method sound, and are baselines and statistics (repeated runs, 95% CIs) fair? | |
| 4 | Are threats to validity and limitations honest and complete? | |
| 5 | Ethics: approvals, consent, disclosure to vendors and maintainers, data handling. Anything missing? | |
| 6 | Is IEEE WIFS first and IEEE TIFS later the right plan? | |
| 7 | Authorship: do you wish to be a co-author? (ICMJE: contribution, revision, approval, accountability.) | |
| 8 | Must-fix items before submission | |
| 9 | Approve submission? (yes / after fixes / no) | |

Record the reply here (date, decision, must-fix list) and in the checklist. **Do not tick "supervisor read" until the reply exists.**

## Email draft (Keshav sends this himself)
> Subject: Request to review my paper draft: LeakTrace (target IEEE WIFS 2027, later IEEE TIFS)
>
> Dear [Supervisor's name],
>
> I have completed a draft of my paper on LeakTrace, targeting IEEE WIFS 2027 and later, in a longer version, IEEE TIFS. Before submitting I would be grateful if you could read it and tell me whether it is ready. I have attached the full version and a condensed version, a one-page note on the novelty claim and the closest prior work, and the ethics and legal notes. A short review form is included in case it saves you time.
>
> I would also like to ask whether you would like to be a co-author, given [your guidance / your contribution to ...].
>
> The code and results are at [repository link]. I would be happy to meet if that is easier.
>
> Thank you,
> Keshav
