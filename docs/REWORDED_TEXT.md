# How well LeakTrace notices rewritten and translated text

Measured on 23 December 2026 with `scripts/reworded_experiment.py`, which downloads the texts. Nobody made these texts for LeakTrace: old and
new translations of the Bible, answers that students copied or rewrote (Clough and Stevenson, "Developing a corpus of plagiarised short
answers", 2011), novels, news, and speeches in the European Parliament with their official translations (Europarl).

"**Chosen on**" means that the settings were picked while looking at these texts, so the line is too kind. "**Untouched**" texts were
not used for that. Judge by those. All of this gives a *hint*, never a finding.

## English texts in other words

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

## Other languages

Two translations of the same Bible passages stand for a text and its rewrite. The settings are those of the English texts; new for each language is only
a list of its 150 most frequent words.

| Text | recognised as a copy | copy or possible rewrite | hint at a wrong document |
|---|---|---|---|
| untouched, German: Schlachter against Menge | 0 of 150 | 106 of 150 | 0 of 150 |
| untouched, German: Schlachter against Grünewald | 0 of 150 | 78 of 150 | 0 of 150 |
| untouched, French: Crampon against Bovet Bonnet | 42 of 150 | 146 of 150 | 2 of 150 |
| untouched, French: Crampon against Perret-Gentil | 2 of 150 | 127 of 150 | 0 of 150 |
| untouched, Spanish: Reina-Valera against Straubinger | 1 of 150 | 102 of 150 | 0 of 150 |
| untouched, Portuguese: Bíblia Livre against Nova Versão | 0 of 150 | 105 of 150 | 0 of 150 |
| untouched, Dutch: Statenvertaling against Canisius | 0 of 150 | 15 of 150 | 0 of 150 |
| untouched, German: speeches of another month (a hint would be wrong) | 0 of 100 | 0 of 100 | 0 of 100 |
| untouched, French: speeches of another month (a hint would be wrong) | 0 of 100 | 0 of 100 | 1 of 100 |
| untouched, Spanish: speeches of another month (a hint would be wrong) | 0 of 100 | 0 of 100 | 0 of 100 |
| untouched, Portuguese: speeches of another month (a hint would be wrong) | 0 of 100 | 0 of 100 | 0 of 100 |
| untouched, Dutch: speeches of another month (a hint would be wrong) | 0 of 100 | 0 of 100 | 0 of 100 |

- **Dutch is weak:** 1 rewrite in 10. Why was not looked into.
- Texts in any other language get no hint of this kind.

## Translations

A translation shares no words with the document, but it keeps names and numbers. LeakTrace compares which of them stand near each other. Words that
stand in very many news and speeches, such as "Germany" or "January", do not count.

| Text | translation noticed | hint at a wrong document |
|---|---|---|
| chosen on: German translation of an English speech, 300 words | 13 of 120 | 1 of 120 |
| chosen on: German translation of an English speech, 1000 words | 26 of 120 | 7 of 120 |
| chosen on: French translation of an English speech, 300 words | 13 of 120 | 0 of 120 |
| chosen on: French translation of an English speech, 1000 words | 29 of 120 | 9 of 120 |
| untouched: Spanish translation, 300 words | 8 of 120 | 0 of 120 |
| untouched: Spanish translation, 1000 words | 36 of 120 | 5 of 120 |
| untouched: Italian translation, 300 words | 9 of 120 | 0 of 120 |
| untouched: Italian translation, 1000 words | 41 of 120 | 9 of 120 |
| untouched: Portuguese translation, 300 words | 12 of 120 | 0 of 120 |
| untouched: Portuguese translation, 1000 words | 40 of 120 | 8 of 120 |
| untouched: Dutch translation, 300 words | 11 of 120 | 1 of 120 |
| untouched: Dutch translation, 1000 words | 37 of 120 | 8 of 120 |
| untouched: Swedish translation, 300 words | 10 of 120 | 0 of 120 |
| untouched: Swedish translation, 1000 words | 41 of 120 | 8 of 120 |
| untouched: Finnish translation, 300 words | 1 of 120 | 0 of 120 |
| untouched: Finnish translation, 1000 words | 17 of 120 | 3 of 120 |
| chosen on: news of the same weeks, compared as if in different languages | 293 of 300 | 85 of 300 |
| untouched: German speeches of another month against English ones (a hint would be wrong) | - | 0 of 100 |
| untouched: Spanish speeches of another month against English ones (a hint would be wrong) | - | 0 of 100 |
| untouched: Finnish speeches of another month against English ones (a hint would be wrong) | - | 0 of 100 |

- **Most translations are missed.** Of passages of 300 words about 1 in 10 is noticed, of 1,000 words about 1 in 3. A text without names and numbers is never noticed.
- **It can point to the wrong document.** Wrong hints in the longer passages are mostly other speeches of the same three days of debate. The news line is
  the worst case on purpose: many of these stories are about the same event, and in 85 of 300 cases a second story got a hint too.
- The rule was made stricter once, after a first run over all these texts, because the news gave too many wrong hints (162 of 300). The stricter rule was picked on
  the German, French and news texts only. It notices fewer translations: before, it was about 4 in 10 of the passages of 1,000 words.
- The English speeches are the same in every line; only the translation is new to the program.

## Not measured

Text rewritten or translated by an AI model, translations into languages with another script such as Hindi, and real leaked documents.
