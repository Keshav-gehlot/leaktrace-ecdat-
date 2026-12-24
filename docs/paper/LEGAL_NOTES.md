# Legal notes for the paper

**Not legal advice.** These are research notes made by an AI assistant (Claude, Anthropic) on 3 Dec 2026 from the sources listed in §4. They tell Keshav what the rules say and what to ask. A person qualified to advise (SRMIST's legal cell, the guide, or counsel) must confirm them before any experiment that depends on them. Until then every conclusion below is labelled `reasoning`, meaning nobody qualified has checked it.

## 1. Rules that apply to every project

### 1.1 Information Technology Act, 2000: sections 43, 66 and 72A (read directly)
- **Section 43** makes a person liable to pay compensation if, **"without permission of the owner or any other person who is in charge of"** a computer, system or network, they (a) access it, (b) download, copy or extract data from it, (c) introduce a contaminant or virus, (d) damage it, (e) disrupt it, or (f) deny access to it, among other acts.
- **Section 66:** doing any section 43 act **"dishonestly or fraudulently"** is an offence, punishable by up to three years' imprisonment, a fine of up to ₹5 lakh, or both.
- **Section 72A:** a person who, **while providing services under a lawful contract**, obtains personal information and discloses it without consent, intending or knowing it is likely to cause wrongful loss or gain, is liable to a penalty of up to ₹25 lakh. The current text says "penalty", not imprisonment.
- **What this means here (`reasoning`):** every test must run on systems we own, or for which the owner gave written permission. Keep that permission with the experiment log. The permission is what keeps an experiment outside section 43.

### 1.2 Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025
- **Commencement:** the obligations that matter for research (sections 3–17, including the section 17 exemptions, and Rules 3 and 5–16) start **18 months after the Rules were published on 13 Nov 2025**. The Government's own press release PIB 2336151 (14 Nov 2026) gives **13 May 2027**. One secondary summary (DSCI) says 13 March 2027; it disagrees with the 18-month wording and the PIB date, so it is not used. Until that date those sections are not yet in force (source: dpdprules.org, which quotes the Gazette).
- **Section 44(2)** omits IT Act section 43A on the same date. Until then, section 43A and the SPDI Rules 2011 still apply to a body corporate handling sensitive personal data. **The SPDI Rules were not read.**
- **Research exemption, section 17(2)(b) (read directly, verbatim quote):** the Act does not apply to processing "necessary for research, archiving or statistical purposes if the personal data is not to be used to take any decision specific to a Data Principal and such processing is carried on in accordance with such standards as may be prescribed".
- **Rule 16 + Second Schedule:** the prescribed standards are:
  - lawful processing;
  - only for the research purpose;
  - limited to the personal data necessary;
  - reasonable efforts at accuracy;
  - kept only as long as needed;
  - reasonable security safeguards against breach;
  - accountability of whoever decides the purpose and means.
  The Second Schedule was read on a secondary site (dpdpa.com); the official Gazette PDF was not opened.
- **What this means here (`reasoning`):** design every study to meet those seven standards now, before 13 May 2027, so nothing has to change on that date. The exemption covers research only. **It does not cover any use that takes a decision about a specific person.**
- **Ethics approval comes in addition to the law, not instead of it.** IEEE policy and SRMIST both require ethics committee approval and consent for studies with people, whatever DPDP says.

### 1.3 SRMIST ethics committee (read directly from srmist.edu.in)
- B.Tech projects go to the **SRM MCH&RC Institute Ethics Sub-Committee (Human Studies)** using **Form A**.
- **Submission:** 10 copies of the proforma and consent forms, each in 2 parts, in **English and Tamil**, sent to the **Member Secretary, Ethics (Human) Committee, Dept of Pharmacology, SRM MCH&RC**.
- **Prerequisite:** Form A asks for the **date of approval by the SRM Scientific Committee**, which has to come first.
- **Search limit:** the search found no separate ethics committee for the College of Engineering and Technology. Ask your guide whether one exists.

## 2. LeakTrace
- **DPDP (`reasoning`):** tracing a leak to a recipient **is** "a decision specific to a Data Principal". The section 17(2)(b) research exemption therefore covers the research evaluation, on synthetic recipients and documents, but **not** a deployment that names real leakers.
- **Deployment:** that would need another lawful basis under the Act (consent, or a section 7 "legitimate use" such as employment). Section 7 was read on 23 Dec 2026, see the update in §2.1; nobody qualified has confirmed that it covers a deployment. Say this in the paper's Ethics section.
- **Embedding marks:** only in documents the organisation owns, after telling recipients that documents are fingerprinted.
- **Evaluation data:** synthetic recipients and documents only. No real staff data.

### 2.1 Leak monitoring (LeakWatch, part of LeakTrace)
These are working notes for the design, not legal advice; §3.1 (written confirmation) applies to them too.
- **Public sources only.** The crawler reads public https pages (paste sites, public channels and repositories, open file-sharing links, news and forums). It never logs in, never joins private groups and refuses any URL that carries credentials. Reading behind a login without the site's permission risks IT Act s.43 (unauthorised access) and s.66.
- **Site rules.** It honours robots.txt and stays out of a site whose robots.txt is access-controlled. Each site's terms of use still need checking before it is added to the crawl list; robots.txt is not permission by itself.
- **Encrypted and personal channels are out of scope.** WhatsApp, Signal and personal mail are end-to-end encrypted or belong to the person; they are not read or intercepted. Intercepting them would need lawful authority under IT Act s.69 and its rules, which an employer does not have.
- **Organisation channels (DLP).** Matching on the organisation's own mail, Drive or Teams, or on managed work profiles, needs a written notice to employees before it starts, a DPDP Act lawful basis (section 7, see the update of 23 Dec 2026 below) and only the data needed for the match. Personal profiles on the same phone stay out.
- **What is stored.** The log keeps the found copy's hash, the matched document, the source URL and the time, not the copy itself. Copies kept as evidence go to restricted storage with a retention period.
- **Found copy ≠ guilt.** A match only says a copy of the document is public. Attribution to a recipient is the separate Tardos decode, which may answer "inconclusive", and a person reviews it before any action (IT Act s.72A covers disclosure of personal information obtained under contract).

- **Update, 23 Dec 2026: the scheduled public web watch** (`webwatch.py`). It follows links and sitemaps on sites the administrator chose, by RFC 9309 and more strictly (it also stays out when robots.txt answers 401 or 403), waits at least 2 seconds between requests, and names itself `LeakTrace-LeakWatch`. The administrator confirms for each site that its terms allow automated reading; that confirmation is logged, not checked. Found pages are kept encrypted and go with the finding's keeping time. The optional web search sends the typed words to Firecrawl.

- **Update, 23 Dec 2026: connected work accounts** (`connect.py`), on Keshav's request to connect live mail and Drive accounts. Personal mail stays out of scope. The notice must switch it on, each person connects their own work account, private domains are refused, and only mail sent outside and Drive files open to outsiders are opened. Sources read for it:
  - DPDP Act 2023, section 7(i) (indiacode.nic.in): use without consent "for the purposes of employment or those related to safeguarding the employer from loss or liability, such as prevention of corporate espionage, maintenance of confidentiality of trade secrets, intellectual property, classified information …". By G.S.R. 843(E) of 13 Nov 2025 the section comes into force 18 months later, about 13 May 2027.
  - European Court of Human Rights, Grand Chamber, *Barbulescu v. Romania* (no. 61496/08, 5 Sept 2017), paragraph 121: prior and clear notice; extent of the monitoring, with content weighed more heavily than flow; a legitimate reason; whether milder ways existed; the consequences; safeguards.
  - Article 29 Working Party, Opinion 2/2017 (WP249): consent at work is highly unlikely to be valid; legitimate interest only when strictly necessary, proportionate and by the least intrusive way. It uses the checking of outgoing mail as an example.
  - These are working notes. A lawyer has to check a real deployment.

- **Update, 24 Dec 2026: requests to remove a copy** (`takedown.py`). LeakTrace writes a request, a person signs and sends it. Sources read for the forms:
  - Regulation (EU) 2022/2065, Article 16(2)(a) to (d): reasons, exact location, name and email, statement of good faith. Article 16(1): hosts must offer an electronic way.
  - 17 U.S.C. 512(c)(3)(A)(i) to (vi): work, material and location, contact, good-faith statement, accuracy, and authority under penalty of perjury. Copyright only; a knowingly false notice makes liable (512(f)).
  - India, Copyright Rules 2013, rule 75(2)(a) to (f): includes an undertaking to sue and to produce the court's order within 21 days. The host acts within 36 hours if satisfied.
  - India, IT Rules 2021, rule 3(1)(d): a host has actual knowledge only through a court order or a notified authority, so a private request under these rules does not bind it.
  - Confidentiality is not copyright: an organisation that does not own the copyright must not use the copyright forms. The forms name no person as the uploader.
  - Working notes. A lawyer has to check a real request.

## 3. What Keshav must still confirm (only a person can)
1. Ask SRMIST's legal cell or your guide to confirm §1–§2. Get the answer in writing and keep it with the paper's ethics records.
2. Ask your guide whether studies by CET students use the SRM MCH&RC ethics sub-committee or a separate committee.
3. Before 13 May 2027, re-check that the DPDP commencement date has not changed.

## 4. Sources (3 Dec 2026)
| Source | Access | Notes |
|---|---|---|
| AWS Penetration Testing policy, aws.amazon.com/security/penetration-testing/ | read-directly | page updated 17 Nov 2026 |
| Microsoft Security Testing Rules of Engagement, microsoft.com/en-us/msrc/pentest-rules-of-engagement | read-directly | |
| IT Act 2000 ss. 43, 66, 72A: indiacode.ecourtsindia.com (republishes India Code; text as on 2 Dec 2026) | read-directly (secondary) | official indiacode.nic.in PDF blocked from this container |
| DPDP Act 2023 s. 17: verbatim on dpdprules.org; MeitY Gazette PDF excerpt via search summary | read-directly (secondary) + search-summary | official PDF not opened |
| DPDP Rules 2025 r. 16 and commencement: dpdprules.org (quotes Gazette G.S.R. 846(E) and PIB 2336151) | read-directly (secondary) | |
| DPDP Rules 2025 Second Schedule: dpdpa.com/schedule/schedule2.html | read-directly (secondary) | official Gazette not opened |
| DSCI summary of DPDP Rules 2025 (dsci.in) | read-directly | gives 13 Mar 2027 for commencement; conflicts with Gazette and PIB, not used |
| SRMIST IEC page, Form A, consent template (srmist.edu.in, webstor.srmist.edu.in) | read-directly | |
| **Not read:** SPDI Rules 2011, DPDP s. 7, Spotify Developer Terms, WhatsApp Terms of Service, the dataset licence (NTP) | — | |
