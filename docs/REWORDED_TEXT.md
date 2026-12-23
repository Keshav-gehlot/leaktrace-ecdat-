# How well LeakTrace notices rewritten text

Measured on 23 December 2026 with `scripts/reworded_experiment.py`, which downloads the texts. English only. Nobody made these
texts for LeakTrace: old and new translations of the Bible, answers that students copied or rewrote (Clough and Stevenson,
"Developing a corpus of plagiarised short answers", 2011), novels and news.

"**Chosen on**" means that the settings were picked while looking at these texts, so the line is too kind. "**Untouched**" texts were
read only after that. Judge by those.

| Text | recognised as a copy | copy or possible rewrite | hint at a wrong document |
|---|---|---|---|
| chosen on: free translation (YLT) | 1 of 150 | 140 of 150 | 0 of 150 |
| chosen on: rewritten with 1,000 simple words (BBE) | 1 of 150 | 45 of 150 | 0 of 150 |
| untouched: translation from another source text (DRC) | 15 of 150 | 132 of 150 | 1 of 150 |
| untouched: free translation (Rotherham) | 3 of 150 | 142 of 150 | 2 of 150 |
| untouched: rewritten passage inside a page of 2,500 words | 0 of 60 | 59 of 60 | 0 of 60 |
| chosen on: answers copied from the text | 16 of 19 | 17 of 19 | 0 of 19 |
| chosen on: answers changed lightly | 11 of 19 | 15 of 19 | 0 of 19 |
| chosen on: answers rewritten | 3 of 19 | 11 of 19 | 0 of 19 |
| chosen on: answers of their own on the same question (a hint would be wrong) | 0 of 38 | 0 of 38 | 0 of 38 |
| untouched: novels against 250 other texts (a hint would be wrong) | 0 of 120 | 0 of 120 | 0 of 120 |
| untouched: news, each against 400 stories and itself | 150 of 150 | 150 of 150 | 8 of 150 |

- A hint at a wrong document sends somebody to look at a text that has nothing to do with the document. News stories about the
  same subject cause most of them here.
- In a page of 2,500 words the rewritten passage has about 300 words. Below about 80 words nothing is said at all.
- Not measured: text rewritten by a language model, translations into other languages, and languages other than English.
