# Searches for Scopus and Web of Science

**Status: not run.** The build environment is allowed to reach both since 25 Dec 2026, but nothing could be searched: both APIs answer 401 without a key, the Scopus website refuses automated visits (403), and Web of Science needs a login. SRM users normally get in through the library. Whoever runs them fills in the table; nothing may be entered that was not searched.

## Scopus (Advanced search)
```
S1  TITLE-ABS-KEY(("traitor tracing" OR fingerprinting OR watermark*) AND ("false accusation" OR "false positive" OR framing) AND (repeated OR adaptive OR sequential OR "multiple testing" OR "multiple comparison*")) AND PUBYEAR > 2020
S2  TITLE-ABS-KEY(("traitor tracing" OR "asymmetric fingerprinting" OR "buyer-seller" OR "leak attribution") AND (("transparency log" OR "public log" OR blockchain OR witness) AND (accus* OR trac*))) AND PUBYEAR > 2020
S3  TITLE-ABS-KEY(("multiple comparisons" OR "family-wise" OR "p-hacking") AND (forensic* OR evidence OR accus*) AND (verifiable OR auditable OR log)) AND PUBYEAR > 2020
S4  TITLE-ABS-KEY(("joint decod*" OR "mixed tuple*" OR "group decod*") AND (tardos OR "fingerprinting code*" OR "traitor tracing"))
S5  REF("Decentralized tracing protocol for fingerprinting system")
```
## Web of Science (Core Collection, Advanced search)
```
W1  TS=(("traitor tracing" OR fingerprinting OR watermark*) AND ("false accusation" OR "false positive" OR framing) AND (repeated OR adaptive OR sequential OR "multiple testing" OR "multiple comparison*")) AND PY=(2021-2026)
W2  TS=(("traitor tracing" OR "asymmetric fingerprinting" OR "buyer-seller" OR "leak attribution") AND ("transparency log" OR "public log" OR blockchain OR witness) AND (accus* OR trac*)) AND PY=(2021-2026)
W3  TS=(("multiple comparisons" OR "family-wise" OR "p-hacking") AND (forensic* OR evidence OR accus*) AND (verifiable OR auditable OR log)) AND PY=(2021-2026)
W4  TS=(("joint decod*" OR "mixed tuple*" OR "group decod*") AND (tardos OR "fingerprinting code*" OR "traitor tracing"))
W5  Cited reference search: Kuribayashi M, APSIPA Trans. Signal Inf. Process., 2019 (doi 10.1017/atsip.2018.28)
```
**Look for:** a paper in which the party that accuses cannot hide how many copies it compared, *and* the stated error covers all of them (the kill criterion of NOVELTY.md section 10). For S4 and W4: an exact bound for innocent people in a mixed group.

| Query | Date | Hits | Titles read | Opened | Meets the kill criterion? |
|---|---|---|---|---|---|
| S1 | | | | | |
| S2 | | | | | |
| S3 | | | | | |
| S4 | | | | | |
| S5 | | | | | |
| W1 | | | | | |
| W2 | | | | | |
| W3 | | | | | |
| W4 | | | | | |
| W5 | | | | | |

Export the results as CSV or BibTeX and put them next to this file, or send them to Claude; the screening can then be done here.
