# Paper length plan (Keshav, 4 Dec 2026)

**Target: 11 pages for the full paper, with a planned condensed version of 7–8 pages.** Pages are IEEE double-column, including references. The paper is written so that the condensed version can be cut from the full one without rewriting.

**TIFS rule:** limit is **13 pages** at first submission and **16** at revision, references included (SPS Information for Authors). At 11 pages there are **2 pages of headroom** for reviewer-requested additions.

**Changed 24 Dec 2026:** the paper goes to IEEE WIFS first, whose limit was **six pages with everything** in 2026. The condensed version is therefore six pages in the IEEE conference layout (`\SHORT`), not 7–8.
The full version stays at 11 pages or less and grows into the TIFS paper once reviews, real photos and people are in it. The budget below is the one for TIFS.

## Page budget

| Section | Full (11 pp) | Condensed (8 pp) | Condensed (7 pp) | What is cut for the condensed version |
|---|---|---|---|---|
| Title, abstract, introduction, contributions | 1.25 | 1.0 | 0.75 | Motivation example shortened; contribution list kept word for word |
| Background, threat model, assumptions | 1.0 | 0.75 | 0.75 | Background cut to what the method needs; threat model and assumptions kept whole |
| Design / method (incl. formal statements) | 2.5 | 1.75 | 1.75 | Proofs and secondary variants move to supplementary material; main definitions and theorem statements stay |
| Implementation | 0.5 | 0.25 | 0 | One paragraph or none; details go to the artifact README |
| Evaluation | 2.75 | 2.0 | 1.75 | Keep the headline RQs, the main results table and the 2 key figures; ablations and extra baselines move to supplementary material |
| Discussion, limitations, threats to validity | 0.75 | 0.5 | 0.5 | Limitations kept in full; discussion shortened |
| Related work | 0.75 | 0.5 | 0.5 | Closest work (from NOVELTY.md) kept; broad survey cut |
| Conclusion + AI-use acknowledgment | 0.25 | 0.25 | 0.25 | Kept |
| References | 1.25 | 1.0 | 0.75 | About 35–45 refs in full; about 25–30 in condensed (closest work and every cited method kept) |
| **Total** | **11** | **8** | **7** | |

## Writing rules so condensing stays easy
1. **Core first:** every section opens with the paragraph that must survive in the 7-page version. Elaboration follows.
2. **Mark long-only material** in LaTeX so one switch builds either version:
   ```latex
   \newif\ifshortversion  % \shortversiontrue for the 7–8 page build
   \newcommand{\longonly}[1]{\ifshortversion\else #1\fi}
   \newcommand{\shortonly}[1]{\ifshortversion #1\fi}
   ```
   Wrap whole paragraphs, figures and tables in `\longonly{...}`. Use `\shortonly{...}` for the one-sentence summaries that replace them, e.g. "details in the supplementary material".
3. **Figures and tables:** mark at most **4 figures and 2 tables** as core; the rest are `\longonly`. Core figures must make sense on their own.
4. **Nothing essential lives only in long-only material:** every claim in the abstract and contributions must be supported by material in the condensed version too.
5. **Supplementary material** (separate file; doesn't count toward the page limit) receives proofs, extra experiments and implementation details, for both versions.
6. **Check both builds whenever the paper changes:** compile both and record their page counts in SUBMISSION_CHECKLIST.md. Full must be ≤11; condensed must be ≤6.
