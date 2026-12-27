# Testing personal copies with real people

The proof ([PERSONAL_COPIES_PROOF.md](PERSONAL_COPIES_PROOF.md)) covers the counting. It cannot show what people really do with a text: whether they notice the wordings, how they copy, how much
gets lost on the way. For that you need people. **No such test has been done yet.**

## Who does what
- **5 to 10 people** who agree in writing beforehand. They get invented texts, no real documents. Ask your guide whether the university wants an ethics form.
- **One organiser** gives out the copies and secretly notes who leaked what.
- **One examiner** gets only the leaked files, runs the comparison and writes down the result **before** seeing the organiser's note.

## Before you start
1. Write down, with date, how many leaks there will be, of which kind, and what counts as found. Do not change it later.
2. Take a text of at least 22,000 English words, so that there are 379 places or more (6,500 words and 111 places if at most two people will mix). Read every place yourself and keep only those where both wordings mean the same.
3. System Settings, Privacy: tick personal copies. Keep the witness running ([INSTALL.md](INSTALL.md), sections 1 and 12).
4. Every person opens their own copy with `leaktrace open --keys FOLDER`.

## The leaks
The organiser draws by lot who does what. From the 11th file of a document on more has to fit ([COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md)), so use several documents.

| Kind | What the person does |
|---|---|
| A | passes the file on as it is |
| B | copies the text into a new file |
| C | types one or two pages again |
| D | photographs or scans all pages (needs Tesseract on the server) |
| E | passes on only half of it |
| F | two people compare their copies and make one out of them, as they like |
| G | three people do the same |
| H | has an AI program or a person rewrite it. Expected: not found |
| I | nobody leaks: the organiser makes a version up from the original. Expected: no report |

## Record sheet
One line for each file. The examiner fills in the left part first.

| File | Places read | Report: nobody / alone / together | Names in the report | *then the organiser:* Kind | Who really | Right? |
|---|---|---|---|---|---|---|
| 1 | | | | | | |

Also ask every person at the end: did you notice wordings that seemed odd? Which?

"Right" means for *alone* that this person's copy was used, and for *together* that every named copy was. Note every innocent person who stood in a report: there should be none.

## What such a test shows, and what it does not
- It shows whether real copying, typing and photographing leaves enough places readable. That is the open question.
- **It cannot confirm the 1 in 1,000.** With no wrong report in 20 files, the true rate can still be as high as 14% (95% confidence), in 100 files as high as 3%. For 1 in 1,000 you would need about 3,000 files.
  That number rests on the proof.
- If 20 of 20 leaks of one kind are found, the true share is at least 86% (95% confidence).
- Report all files, also those that went wrong or were unreadable. Leaving them out makes the result look better than it is.
- Names stay with you. Publish only counts, and nothing that identifies a person goes into this repository.
