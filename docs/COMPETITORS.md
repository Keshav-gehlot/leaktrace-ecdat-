# Market study: LeakRemover, DoveRunner and who else is there, and the gaps

Read on 24 December 2026, only from the services' own public pages and the public sources named here. We did not use, buy or
test any of them. **"Not stated" means: not on the pages we read.** It does not mean that a service cannot do it. What a service says
about its own results is its claim, not a measurement of ours.

## 1. In short
- **The goal itself is not new, for documents either.** Marking each copy is sold (EchoMark, TraceReceipt, Imatag, Markedfile). Finding a leaked
  document on the web and having it removed is sold too (ReliaQuest, CybelAngel, Group-IB, CloudSEK).
- **We found nobody who joins both for text documents.** That is a gap in the market, not a contribution to science: any of them could add the other half.
- **"A result anybody can verify" is also sold already,** since November 2026 by TraceReceipt. What their receipt proves is that *the service
  said so*. Nobody outside can check whether the service was right.
- **So the claim has to be narrower and sharper:** not "we trace, find and remove", but **"nobody has to believe us, or our server, at any step."**
- **They are far ahead of LeakTrace** in the places they search, in speed, in staff, and in marks that survive photos.

## 2. The two services

| | LeakRemover | DoveRunner (formerly PallyCon) |
|---|---|---|
| Made for | Creators who sell photos and clips | Film, series and sports services |
| Protects | JPG, PNG and WebP photos; short clips through preview pictures | The documentation says "Supports video contents only"; the marketing page says the technique also suits pictures, sound and documents |
| A mark for each person | Up to 100 marked copies of a photo | A mark for each viewing session; also for each distributor |
| Finds copies | Daily to hourly scans, by price | Searches by title and other details the customer gives |
| Takedown | Sends DMCA notices to site, host and Google; other search engines and Telegram in higher plans | DMCA notices, automatic or by hand; can also block the account that leaked |
| Whose copy was it? | Reads the mark in leaks its own scans find | Reads the mark from a sample of at least 5 minutes of video; the user data are in its database |
| What it says about proof | "The match identifies the copy, not who posted it." A marked copy does not prove that the fan leaked it | Says that no false result is produced; no measured rate on the pages read |
| Limits it names | Extreme cropping, heavy filters, pictures made anew by AI | Shaky handheld recordings; low resolution or bitrate |
| Two people compare their copies | Not stated | Resists switching between sessions; no number of people stated |
| Check by an outsider | Not stated | Not stated |

## 3. The rest of the market
### 3.1 Services that mark each person's copy of a document

| Service | What it does | Proof it gives | Several people mix their copies | Web search, takedown | Price |
|---|---|---|---|---|---|
| **[TraceReceipt](https://tracereceipt.com/)** (closest; run by its founder, serves India, documents since November 2026) | PDF, Word, PowerPoint, Excel, text, pictures, sound, video | Receipt signed by the service (Ed25519), checkable offline, optional outside timestamp. Its own limit: it proves "that our service produced this verdict" | [Tested with two](https://tracereceipt.com/research/attribution-errors/): in 240 scans it named nobody, and never a third person | Not offered on the pages read; it compares itself with takedown services | from US$12 a month |
| **[EchoMark](https://www.echomark.com/pricing)** | Mails, documents, screens; says it reads photos, retyped and reworded parts | Report with a "chance of error"; does not establish who disclosed it | Not stated | Not stated | US$20 a month; organisations by quote |
| [Imatag](http://www.imatag.com/blog/digital-watermarking-for-pdfs-imatag-launches-invisible-protection-for-documents) | Pages of a PDF, also on the customer's own computers | Confidence for the file and for each page | Not stated | Searches the web for pictures and video, from €299 a month | marks: by quote |
| [Markedfile](https://markedfile.com/) | Pictures, PDF, video | A score it calls "a heuristic"; "A match points to a copy, not a person" | Not stated | Not stated | free to US$50 a month |
| [trapstreet](https://www.northward.ch/trapstreet) | Exported data and files | Signed report with the probability of a coincidence | Says that tracing still works; no number | Not stated | not read |
| [CreatorSense Trace](https://www.creatorsenseai.com/trace-robustness.html) (creators' photos and video) | A mark for each buyer | Evidence pack with a public checker; publishes every miss | Tested with two: named nobody | ["Not a takedown service and won't become one"](https://www.creatorsenseai.com/trace-vs-takedown-services.html) | not read |

LeaksID (G-71), Steg.AI and Digimarc offer document or picture marks as well; their pages were read only in part. According to CreatorSense, Privly sells
marks and takedowns together, for photos and video.

**A visible name on every page is ordinary today:** Microsoft 365 puts it into Word, Excel and PowerPoint
([dynamic watermarking](https://techcommunity.microsoft.com/blog/microsoft-security-blog/general-availability-dynamic-watermarking-for-sensitivity-labels-in-word-excel-a/4382614)),
and data rooms have it from about US$50 a month. LeakTrace's "only look" pages are no selling point by themselves.

### 3.2 Services that find leaked documents and have them removed

| Service | What it looks for | Takedown | Whose copy? |
|---|---|---|---|
| [ReliaQuest](https://www.reliaquest.com/blog/reliaquest-digital-risk-protection) (formerly Digital Shadows) | [Markings and labels inside documents](https://www.bytes.co.uk/download_file/force/7307), company names; file hosts, Scribd, code sites, Telegram, dark web | Yes, done for the customer | Not stated |
| [CybelAngel](https://cybelangel.com/data-breach-prevention) | Exposed files on cloud storage, network drives and sharing sites | Yes, on request | Origin of the incident "where it can be identified" |
| [Group-IB](https://www.group-ib.com/products/digital-risk-protection) | Keywords and patterns; paste sites, dark web | Yes, in three stages | Not stated |
| **[CloudSEK](https://www.cloudsek.com/blog/enhancing-cybersecurity-real-world-impact-of-cloudseks-xvigil-digital-risk-protection)** (India) | Leaked documents, passwords | Yes. A customer tells of 200 leaked pages found and removed | Found by an investigation, not by a mark |
| [ShieldPro](https://shieldpro.app/) (India) | Pirated courses and PDFs on Telegram | Yes | Not stated |

Prices are by quote. One publisher puts an average contract at about US$79,000 a year (Compare Market Research; not checked).

## 4. The gaps, after the second round
The first version of this table was too generous to us. Most of its seven gaps turned out smaller, and one is dropped.

| | Gap | What the market has | What is left | Strength |
|---|---|---|---|---|
| 1 | Mark, search, remove and name the copy, all in one place, for text documents | Each half is sold | Nobody found who joins them | A product gap. **Not a research claim** |
| 2 | **An outsider can check "whose copy was it"** | Signed receipts (TraceReceipt, trapstreet, CreatorSense). They show that the service said so and that nothing was changed since | The service could sign a wrong name, by mistake or on purpose, and the signature would still be valid. Its list of who got which copy is its own. Nothing shows that the rule was fixed before the leak, or that the person really received the copy | **Strong. The heart of candidate A** |
| 3 | **The chance of naming the wrong person, over all tries** | TraceReceipt: 0 wrong in 7,596 marked copies, made-up files. trapstreet: a probability in each report. Whoever scans often enough gets a wrong match in the end, and no page read says how an outsider learns how many scans there were | A limit that is proven beforehand, covers every file ever compared, and a count that an outsider can check ([COUNTED_COMPARISONS.md](COUNTED_COMPARISONS.md)) | **Strongest for the paper** (NOVELTY.md §10): machine-checked, not reviewed |
| 4 | People who mix their copies | Two services tested two people. They name nobody then, which is safe but finds no one | Naming one of them. LeakTrace does that for up to three, in long texts, in simulation | Medium |
| 5 | **The site cannot check a takedown request.** False ones are documented: one analysis in the Lumen database found 33,988 | [Signed, timestamped captures of the page](https://docs.webresourceledger.com/use-cases/takedown-evidence) and checks of the sender. They show what the page looked like, or who is asking | That the text on the page was registered earlier, without showing the site the confidential original | **Strong as a problem.** Candidate C; whether sites want it is unknown |
| 6 | The customer hands the secret to the service | Imatag marks on the customer's own computers. TraceReceipt deletes files after marking | Little | Weak. **Dropped as a claim** |
| 7 | **Evidence that still counts in ten years** | Ed25519 signatures, which a large quantum computer would break; an outside timestamp at best | Post-quantum signatures and witnesses for an accusation against a person | **Strong for candidate A.** Renewal itself is known from archive standards (RFC 4998, RFC 5698, ETSI TS 119 511) |

**What an outsider can check, side by side**

| Question | TraceReceipt (closest) | LeakTrace |
|---|---|---|
| Was the result changed afterwards? | Yes | Yes |
| Was the rule for naming fixed before the leak? | Not stated | Yes, it is in the witnessed log |
| Did the person really receive this copy? | The service's own list | The person's own signature |
| Can the operator make up a result alone? | Not excluded on the pages read | Not alone, if the person's computer knows the real witness. Server and a single witness together can |
| Does it hold after a break of today's signatures? | Not stated | Designed for it; the proof is open |
| Does it work on photos and screenshots? | Screenshots yes, photos in development | Only as readable text |

## 5. What LeakTrace adds because of this study
In the console: **Evidence Management**, **Public web**.

1. **Every copy is followed:** online, request written, request sent, refused, no longer there. If it comes back, the new finding names
   the old one. "No longer there" is never typed in by a person: LeakTrace saw it.
2. **Requests** by the site's own rules, the EU's Digital Services Act, US copyright law (DMCA) or India's Copyright Rules. A person reads the text,
   confirms it and sends it. LeakTrace sends nothing by itself, and never names a person as the one who uploaded the file.
3. **A proof for the site.** The log holds one hash for each document. The proof opens only what stands on the page. The site sees that this
   passage was registered before, and when the witnesses saw it. It learns neither the title nor the rest of the text, nor who received it.
4. **More copies:** search words taken only from text that is on the public page.
5. **Whose wording:** the page is compared with each person's personal copy (experimental, a lead and not proof).

Measured with `python scripts/notice_experiment.py`: public English texts (the help texts that come with Python), simulated changes:

| Question | Result |
|---|---|
| Size of a proof | 46 KB for a document of 500 words, 140 KB for 50,000; signatures come on top |
| Copies with changed words that still get a proof | all 66 with up to 3% of the words changed, 64 with 5%, 51 with 10% |
| Pages with other text | 4,290 pairs. 42 reach the limit, and each of these quotes the other text with at least 102 identical words in a row. The best other pair agrees by 66%; 80% is needed |
| Somebody registers a heap of other people's texts to claim a page | none of 12 pages. With 544,000 words the best agrees by 66%, so the check does not accept documents above about 100,000 words |

**What the proof does not show**
- **Who owns the text.** A document that quotes a public text also "proves" that text.
- **That the document was registered before the upload,** if it was not. A document registered today proves nothing about an older page.
- **Anything, to a site that knows none of the witnesses.** The date is the witnesses' word. No witness that hosting companies already trust
  exists today. This is the largest open point.

## 6. Where they are better
- **Places:** social networks, Telegram, file hosts, search engines. LeakTrace reads only public pages without a sign-in and without JavaScript.
- **Speed and standing:** LeakRemover reports a median of 7 minutes until Google has looked at its reports. LeakTrace has no such
  standing, and a person sends each request.
- **Marks:** theirs survive screenshots and photos. LeakTrace's personal copies survive those only as readable text, and rewriting removes them.
- **Photos and video:** LeakTrace does neither.

## 7. Does takedown work at all?
- 29.6% of reported clickbait PDFs were removed, against 6.1% of those not reported ([EuroS&P 2024](https://trouge.net/papers/infrast_clickbaitPDF_eurosp24.pdf)).
- At free file hosts, 30% of harmful files stayed reachable after repeated reports ([CISPA](http://cispa.de/en/research/publications/213227-from-signup-to-takedown-an-analysis-of-malicious-file-distribution-in-free-hosting-providers), abstract only).
- LeakRemover itself writes about success rates in its trade: ["Nobody audits those numbers"](https://leakremover.ai/leakremover-vs-takedowns-ai).

So a tool must keep looking after the request is sent, and must not count "sent" as "removed".

## 8. Who would pay, and how large is the market?
**This is reading, not customer research. We have talked to nobody.**

| Group | Why it fits | Why it may not |
|---|---|---|
| **Listed companies in India and their advisers (best fit)** | [SEBI's insider-trading rules](https://www.sebi.gov.in/sebi_data/attachdocs/aug-2026/1786963663321.pdf), regulation 3(5) and (6), demand a register of who received price-sensitive information. It "shall not be outsourced", needs "time stamping and audit trails to ensure non-tampering", and is kept for at least eight years. Leaks must be investigated and reported. LeakTrace runs in the house, signs and witnesses, and is built for long-lived evidence. In March 2026 a managing director [paid ₹23.4 lakh](https://www.corporateprofessionals.com/articles/sdd-under-the-pit-regulations-the-information-identification-challenge) to settle a case about such a register, without admitting anything | LeakTrace has no fields for the kind of information or the PAN today, and nobody has checked it against the rule. Products made for this register exist ([InsiderQ](https://erp.naapbooks.com/sdd-software), [Orion](https://www.orionlegalsupplies.in/structured-digital-database-sebi)); they were found, not studied |
| Exam boards in India | NEET-UG 2026 was cancelled after a leak. A law of 2024 punishes leaks | In [India Today's look at 12 state exams](https://www.indiatoday.in/india/story/india-exam-paper-leaks-analysis-printing-stage-most-common-breach-point-2958081-2026-07-28) the printing stage was the most common point. In 2026, [says the CBI's charge sheet](https://www.thehindu.com/news/national/neet-paper-leak-case-cbi-charge-sheet-details/article71316899.ece), questions were memorised and written down by hand. A mark in a file helps only while the paper is digital. A student project ([Binack23/leak-trace](https://github.com/Binack23/leak-trace)) and TraceReceipt aim at this already |
| Law firms, mergers, investors | Few people, long texts, high damage | Data rooms are established there |
| Creators and film | Large demand | LeakRemover, DoveRunner and many others; LeakTrace does no pictures or video |

**Market size: do not quote one number.** Publishers disagree by a factor of up to about fifty.

| Market | Estimates for 2026 |
|---|---|
| Finding leaks outside the company ("digital risk protection") | US$2.0 billion, 4.0 billion or 97 billion |
| Stopping leaks inside the company ("data loss prevention") | US$3.9 billion, 4.2 billion or 43 billion |
| Digital watermarking | US$1.8 billion (one source) |

Sources: Compare Market Research, Global Market Insights, Fortune Business Insights, Mordor Intelligence; read as search extracts, methods not checked.

**Better numbers for a slide,** because they come from the cost of leaks: 53% of insider incidents are carelessness and 27% are malicious
([Ponemon 2026](https://ponemonsullivanreport.com/2026/05/2026-cost-of-insider-risks-global)); an average data breach in India costs ₹25.5 crore
([IBM 2026](https://in.newsroom.ibm.com/India-Records-its-Highest-Average-Cost-of-a-Data-Breach-2026)). Both are commissioned studies.

## 9. The name "LeakTrace" is taken
| Who | What |
|---|---|
| [LeakTrace Inc.](https://www.getleaktrace.com/company), Ontario, since 2024 | Security company; checks firms from outside |
| [leaktrace.net](https://leaktrace.net/) | Checks e-mail addresses against known breaches |
| [ehansih/leaktrace](https://github.com/ehansih/leaktrace), April 2026 | Open source: **a mark in each person's copy of a document, to find the leak** |
| [Binack23/leak-trace](https://github.com/Binack23/leak-trace) | Student project: marks in printed exam papers |

For the M.Tech project this matters little. For a product, a trademark or an app store it does, and the paper should cite the two projects. Trademark
registers were not searched. **Keshav decides about the name.**

## 10. What to do with this
1. **Say one sentence, everywhere:** "Others tell you whose copy leaked. With LeakTrace nobody has to take our word for it."
2. **Do not compete on search.** Let people hand in what a service such as CloudSEK or ReliaQuest finds, and check it here.
3. **Aim the first pilot at price-sensitive documents of a listed company,** after talking to a compliance officer.
4. **Measure what the closest service measures:** wrong names, two people who mix copies, every miss, published with its limits.
5. **Real photos and prints** remain the largest gap on our side.

## 11. Sources
LeakRemover: [home](https://leakremover.ai/), [invisible watermark](https://leakremover.ai/invisible-watermark), [pricing](https://leakremover.ai/pricing),
[terms](https://leakremover.ai/terms-of-service). DoveRunner: [forensic watermarking](https://doverunner.com/products/forensic-watermarking/),
[concepts](https://docs.doverunner.com/content-security/forensic-watermarking/getting-started/fwm-concepts),
[detection service](https://docs.doverunner.com/content-security/forensic-watermarking/detecting/watermark-detection-service/),
[anti-piracy guide](https://docs.doverunner.com/content-security/anti-piracy/anti-piracy-service-guide),
[robustness](https://support.doverunner.com/hc/en-us/articles/47901644470809-How-robust-is-it-against-various-attacks-on-watermark-data).
Sources of section 3 are linked there. Others: [EchoMark FAQ](https://www.echomark.com/faq), [EchoMark leak report](https://support.echomark.com/hc/en-us/articles/12346439446164-Leak-Report),
[LeaksID](https://leaksid.com/), [Steg.AI](https://steg.ai/products/leak-protection), [Digimarc](https://www.digimarc.com/solutions/leak-detection).
False requests: [Lumen, 2022](https://lumendatabase.org/blog_entries/over-thirty-thousand-dmca-notices-reveal-an-organized-attempt-to-abuse-copyright-law).
The laws behind the four request forms are listed at the top of `src/leaktrace/takedown.py`; the forms are templates and no legal advice.
