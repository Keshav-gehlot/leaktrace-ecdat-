# Privacy: what the law asks, what the code does, what the organisation must do

Written 22 Dec 2026. **Not legal advice; nobody qualified has reviewed this page or the notice
text.** Sources read: GDPR (Regulation (EU) 2016/679); EDPB Guidelines 05/2020 on consent and
02/2025 on blockchain (v2.0); India's Digital Personal Data Protection Act 2023 (DPDP Act) and
DPDP Rules 2025 (G.S.R. 843(E) and 846(E), 13 Nov 2025). The DPDP duties below apply from
**13 May 2027**; the software already follows them.

## What is recorded, and nothing else
| Recorded | Not recorded |
|---|---|
| name, role, device name, last contact | contents of files, messages, mail, calls, contacts, photos outside LeakTrace's own mail |
| messages and files sent with LeakTrace's own mail, encrypted, until they are deleted or their keeping time ends; who sent what to whom, and when | mail in any other account, unless the person connected it (see [Connected work accounts](#connected-work-accounts)) |
| each protected document opened, refused or handed over by an administrator, and when | location, browsing, passwords, typing, screen |
| for a file that **matches** a protected document: name and folder below the checked folder, hash, which document, how closely, when | files that do not match: they are checked on the device and never reported |
| groups, and what is shared with whom until when; a person's public keys and key requests | private keys and their passphrase: they stay in the person's browser or program |
| for a work account the person connected: its address, an encrypted permission to read it, how many messages and files were opened; for a match the document, how closely, a hash, when, and the domains outside (for Drive also the file's name) | received mail; messages and files that stay inside; anything about those that do not match |
| answers to the notice, requests and replies | the full path (it would name the person's user folder) |

"Collect everything in the background" is deliberately limited to this list: both laws allow only
what the stated purpose needs (GDPR Article 5(1)(c), DPDP Act section 6(1)), and CLAUDE.md section 4
rules out chats and personal mail.

## Requirement by requirement
| Requirement | Where it is met |
|---|---|
| Notice before collection: who, what, why, legal ground, recipients, transfers, keeping time, rights, complaints (GDPR Art. 13; DPDP Act s. 5, Rules r. 3) | `privacy.notice`; shown as a pop-up in the desktop app, the Android app and the console |
| Nothing before an answer; a new answer after every change | `central.notice_ok`: devices and people get 403 `needs_notice`; `version` is a hash of the text. Not covered: what an administrator enters (the account itself, a document handed over); the notice says so |
| A clear yes, not a preset one | two equal buttons; the keyboard focus starts on "I do not agree"; the pop-up cannot be dismissed on the phone and in the console |
| Withdrawing as easy as agreeing (GDPR Art. 7(3); DPDP Act s. 6(4)) | "Stop and withdraw" in the same window; checks end at once, also offline (`device.stop`), and the sign-in entry or scheduled job is removed |
| Proof of the answer (GDPR Art. 7(1); DPDP Act s. 6(10)) | `notice.answered` events with version and time |
| See and take one's data (GDPR Art. 15, 20; DPDP Act s. 11) | "See my data" in plain words, and the whole as a file; `GET /me/data` |
| Correction, erasure, objection (GDPR Art. 16, 17, 21; DPDP Act s. 12) | "Ask the organisation" in the apps, `POST /me/requests`; the administrator answers in the console; due date 30 days (GDPR Art. 12(3): one month) |
| Erasure although the log is append-only | the log holds only a salted SHA-384 commitment of each event; erasing removes details and salt (`central._wipe`), the entry stays and the log still verifies. EDPB Guidelines 02/2025, paragraphs 52 and 53, describe this approach |
| Kept no longer than needed (GDPR Art. 5(1)(e); DPDP Act s. 8(7)) | `keep_days` and `evidence_days`; `central.purge` runs at start and daily. Rows of an open investigation stay until it is closed. **Backups:** what was erased stays in them until they are deleted after 7 days; daily ones start only when the notice says so (`backups`), and after a restore it has to be erased again ([OPERATIONS.md](OPERATIONS.md)) |
| Security (GDPR Art. 32; DPDP Act s. 8(5), Rules r. 6) | TLS 1.3 with a key per device or a certificate; files encrypted at rest; tokens stored hashed; roles; every SOC lookup logged |
| No automated decisions about people (GDPR Art. 22) | a finding is a lead; a person opens, investigates and closes it |
| Children (DPDP Act s. 9) | the answer says "I am 18 or older"; the software is for staff only |

## What only the organisation can do
1. **EU: choose the legal ground.** Consent is rarely valid between employer and employee (EDPB
   Guidelines 05/2020, paragraph 21), so the default is legitimate interest (Art. 6(1)(f)). That
   needs a written balancing test. The "I agree" button then documents that the person was
   informed; it is not the legal ground.
2. **EU: do a data protection impact assessment** before monitoring staff (Art. 35), check national
   employment law (Art. 88), and inform or ask the works council where there is one.
3. If the database is hosted (for example at Neon), that company stores everything in it, names included: sign its data
   processing agreement (GDPR Art. 28), choose the region, and name it in the notice. The console warns while the notice
   does not name a hosted database or the mail service. The stores for outside proof get hashes only. If alerts go by mail
   (Resend) or to a chat or incident service (`LEAKTRACE_ALERT_URL`), name that service as a recipient too. The
   message holds no personal data, but the service learns that a document ID was found.
4. Keep a record of processing (Art. 30) and name a data protection officer if one is required.
5. **Report breaches**: EU authority within 72 hours (Art. 33); India's Data Protection Board and
   the people concerned without delay, with details to the Board within 72 hours (Rules r. 7).
   LeakTrace does not send these reports.
6. **India: offer the notice in English or a language of the Eighth Schedule** (s. 5(3)). Only an
   English notice is shipped.
7. India: keep logs for at least one year (Rules r. 8(3)); the console warns below 365 days.
8. Answer requests in time and give people who say no another way to work.
9. Install the device apps only on devices the organisation manages (CLAUDE.md section 4).

## Copies that people hand in
A file, photo, saved mail or zip that somebody hands in is read once in memory and not stored; its hash, the place
given and any match are. Hand in single mails or a DLP export of flagged ones, not whole mailboxes: checking those
would need a notice that says so.

**People without an account** can do the same with a link the administrator gives out. The page tells them who receives what they send, what is
kept and for how long. Kept are the hash, the time, the link, what they write about where they saw it, and whether it matched; never their name
or network address, unless they write it themselves. What they send waits encrypted until it is compared, usually less than a minute, and is
then deleted. The page never says whether it matched. A proxy in front of it may keep network addresses in its own records: switch that off or name it.

## Public web pages
The administrator chooses the pages, sites and searches, and confirms having checked each site's terms of use. LeakTrace
reads them without signing in and keeps only the addresses, the time and, where a copy was found, the page itself. That page can
hold data about other people. It is therefore encrypted, every look at it is logged, and it is removed together with its
finding when the keeping time ends. Search words go to Firecrawl: do not search for people. The notice tells staff that
public pages are read; that sentence is new since 23 Dec 2026, so everybody is asked again.

**Requests to remove a copy** hold the name and address of the person who sends them. The server writes the text and forgets it: the log keeps
only its hash, the law it names, where it was sent and what came of it. The proof that goes with it names nobody and shows only text that is on
the page already. A site may publish a request, for example in the Lumen database.

## Connected work accounts
Off by default. It works only after the administrator switched it on in the notice **and** the person connected their own account.

- **Mail:** only messages sent after connecting. LeakTrace first reads who a message goes to and opens it only if that is somebody
  outside the organisation's domains. Received mail is never opened.
- **Drive:** the list of files the person owns and who can open them. A file is opened only if somebody outside, or anyone with the link, can open it.
- **After an interruption** (server off, permission expired at Google) it goes on where it stopped. What happened while the organisation had
  switched it off, or while the account was disconnected, is not read later.
- **Kept:** see the table above. The message or file is read in memory and not stored.
- **Ending it:** the person or the administrator disconnects; answering no, withdrawing or being erased does the same, and so does switching
  it off in the notice. The permission is given back to Google and deleted here; while Google cannot be reached this is tried for three days, and nothing is read any more.
- **Not the least intrusive step.** The European Court of Human Rights asks for clear notice in advance, a weightier reason for reading
  content than for seeing who writes to whom, and a look at milder ways first (*Barbulescu v. Romania*, no. 61496/08, 5 Sept 2017,
  paragraph 121). The Article 29 Working Party found consent at work highly unlikely to be valid (Opinion 2/2017). Write down the reason and
  the milder ways you considered, involve the works council where there is one, and tell people that saying no has no consequences.
- India: section 7(i) of the DPDP Act names safeguarding the employer from loss, such as corporate espionage, as a use without
  consent. It is not yet in force (13 May 2027), and nobody qualified has confirmed that this covers mail and Drive.
- Private accounts are refused by their domain. What people keep privately in a work account is covered by the same rules: tell them.

## Looking only, rewritten text, personal copies, sealed files
- **Only look:** the first page a person opens is a receipt like any other. How long they looked, or at which page, is not recorded. Each page
  carries the person's name, the time and a code. A photo that is handed in can lead to them through the code: a lead, not proof
  ([LOOK_ONLY_CODES.md](LOOK_ONLY_CODES.md)).
- **Hints at rewritten text** come only from handed-in files and public pages, never from somebody's device, mail or Drive. The console calls
  them hints, because they are wrong now and then: do not act against a person on a hint.
- **Personal copies** tie a wording to a person. That is personal data for a purpose of its own, so it is off until the notice says so. A witness sees which
  public key received which document, not the name. A fit is a lead; decisions about people need more than that and a human who looks at it (GDPR Article 22).
  If people mixed their copies, two or three of them are named together. At least one of these copies was used, so an innocent person can be among them: treat nobody in such a
  report as the one who did it. The notice says this too.
- **Sealed only:** the administrator can make the server refuse documents and mail that are not sealed. The notice then says so.
- **Sealed mail** hides the content from the organisation that runs the server. Who wrote to whom, when and how much stays visible and is kept as
  long as other mail. An export of someone's own data contains their sealed messages as they are stored; only their key opens them.
- **Updates:** the server asks GitHub for new versions and sends nothing about people. Devices ask only their own server.

## Known limits
- An evidence package holds names, times and, if chosen, the found copy. Only the administrator and the security team can make one, and each one is written to the
  log. A package that was handed out is not reached by an erasure: note who has it, encrypt it to the person it is for, and ask for its deletion when the case is closed.
- Erasure covers LeakTrace's database. Backups, saved receipts and copies a person exported are
  outside it.
- A signed receipt names a document and a session, not a person; the link to the person is a
  database column and is erased. Without that link the receipt no longer supports an accusation.
- Databases made before 22 Dec 2026 held names and paths in the log itself and are refused.
