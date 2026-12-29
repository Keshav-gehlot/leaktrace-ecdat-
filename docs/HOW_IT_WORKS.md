# How LeakTrace works

LeakTrace protects an organisation's confidential documents. It records who received which document in a way that nobody
can quietly change later, and it looks for copies that turn up where they should not be. ECDAT, its second part, finds out
which cryptography a system uses, so that the evidence can be renewed before an algorithm becomes unsafe.

This page explains the whole application for readers who are new to it. As of 27 December 2026 it is a test version and a
research project of SRMIST, not a finished product.

## 1. The parts

![The parts of LeakTrace](diagrams/parts.png)

| Part | What it is | Who uses it |
|-----|--------------|--------|
| **LeakTrace Server** | One program on one computer of the organisation. It keeps the documents, the rules, the log and the findings. | The administrator starts it |
| **Web console** | The pages the server shows in a browser. What you see depends on who signs in. | Administrator, every person, security team |
| **LeakTrace Agent** | The app on people's computers and Android phones. It looks for copies in agreed folders, opens documents, has LeakTrace's mail and keeps an eye on the server. | Every person who agreed |
| **Witness** | A small program that checks the server's log and signs it. For sealed documents it also holds half of the key. | An independent person or department |
| **ECDAT** | A scanner that lists the cryptography in source code, programs and container images. | Whoever looks after the systems |

## 2. The life of a document

1. **Add it.** The administrator adds a document. The server encrypts it and makes a *fingerprint*: a list of numbers
   calculated from short pieces of the text. The text cannot be read back from the numbers, but somebody who has them can
   test a guess.
2. **Decide who may open it.** It can be shared with a role, a group or one person, with or without an end date, to save or only to look at.
3. **Open it.** Every opening gives a signed *receipt*: which document, which session, when. A refused try is recorded too.
4. **Record it.** The receipt goes into the *log*. The log can only grow. If anybody changes or removes an old entry, the
   check of the log fails.
5. **Have it witnessed.** Witnesses compare the log with what they saw last time and sign it only if it has just grown. Until
   enough of them have signed, the console shows the record as "Pending".
6. **Look for copies.** The apps, the public web watch and connected work accounts compare what they see with the fingerprints.
7. **Follow up.** A match becomes a *finding*. The security team gets an alert, looks at it, writes notes and closes it. For a copy
   on a public page, LeakTrace writes a request to remove it, with a proof the site can check, and watches whether it goes away.
8. **Keep it valid.** Before an algorithm reaches its end date, the receipts that depend on it are signed again with another one.

## 3. Opening a document

There are five ways. The administrator chooses for each document.

| Way | What the person gets | What it is good for |
|-----|--------------|--------------|
| **Open and save** | The file, and a receipt signed by the server | Everyday documents |
| **Only look** | Pages as pictures with their own name and a code on them; no file leaves the server | After the end date nobody has a file from LeakTrace |
| **Key request** | The key, after the person signed and witnesses signed the log | A receipt that the person signed too |
| **Sealed** | The same as a key request, but the server has only half of the key | Documents the server's operator should not read |
| **Personal copy** (experimental) | The document in a wording of their own | A lead to whose copy was leaked |

**Key requests** work like this:

![How a document key is released](diagrams/opening.png)

- The person's keys are made on their own computer or phone, by the app or the browser, and stay there. The server knows only the public halves. A backup locked
  with a passphrase brings the same keys to another device.
- The app checks everything itself before it opens a document. The browser gets its program from the server each time, so against a dishonest
  server the app is the safer way.
- The administrator can make key requests the only way to get documents. The administrator can still release a document
  directly; that is recorded as well.
- A receipt without the person's own signature supports an investigation, but not an accusation.

**Only look.** Each page carries a code that belongs to this one look. If a photo or screenshot of it turns up, the code leads to
the person who was shown the page. That is a lead, not proof: [LOOK_ONLY_CODES.md](LOOK_ONLY_CODES.md). The apps for Windows and Android keep the page out of
screenshots; a camera cannot be stopped.

**Sealed documents** are encrypted on the owner's computer, before the server gets them. The key is cut into two halves that say
nothing on their own. The server keeps one, a witness the other. The witness checks the signed request itself before it passes its
half on. The server and a witness together could still open the document. The administrator can make the server take sealed documents and
sealed mail only.

**Personal copies** say "for example" to one person and "for instance" to another, in places the administrator picked. When a
copy is found, its wording is compared with what each person received. A fit names the copy, not who passed it on: a copy
can be stolen, lent or left open. In a long document it also works when two or three people mix their copies; the report then names them together, and each of them
explains places in the file that the others cannot: [what is proven](PERSONAL_COPIES_PROOF.md), [what was measured](PERSONAL_COPIES.md).
Whoever compares enough files finds one that fits somebody innocent by chance. So the witness gives every file a number, in the log, before there is a result. The later the number, the
more has to fit, and somebody outside can count all tries: [counted comparisons](COUNTED_COMPARISONS.md).

**The app checks the server.** At the first contact it notes the keys of the server and the witnesses. After that, about every half hour (on a phone every hour), it
asks for the state of the log, checks that the log has only grown, and looks up every receipt the person got. If something does not fit, the app shows it in red,
keeps the evidence and opens no document until the person has asked the administrator. It cannot notice a server that was dishonest at the very first
contact, and it cannot tell an attack from an old backup that was put back.

## 4. Finding copies

**How two texts are compared.** LeakTrace takes the letters and digits of a text, ignores spaces, punctuation and capitals,
and turns short overlapping pieces into numbers. If at least half of a file's numbers belong to a protected document, it
is a match. So a copy is found even when it was renamed, saved in another format or shortened. Tables are also compared
by which values stand in the same row, so moved or removed columns do not hide them.

| Where | How | How often |
|----|--------------|-------|
| Computers | Downloads, Documents, Desktop and cloud folders, by the app. The comparison happens on the computer; only matches are reported. | About every 30 minutes, not on battery |
| Android phones | Download and Documents, by the app | About every hour, not when the battery is low |
| Public web | Sites, pages and searches the administrator chose. It never signs in and follows each site's `robots.txt`. | As set for each entry |
| Work accounts | Mail sent outside the organisation, and Drive files that outsiders can open. Only for accounts people connect themselves. | About every 15 minutes |
| LeakTrace's own mail | Text and files before delivery, except sealed messages. Nothing is delivered if somebody it is addressed to may not open the document. | With every message |
| Handed-in copies | Something a person saw in a chat or elsewhere and hands in: in the console, with **Hand in a copy** in the app, or on the phone with **Share**. Photos and scans need Tesseract on the server. People without an account can do it through a link from the administrator. | When somebody hands one in |

It reads PDF, Word, PowerPoint, Excel, Access, OpenDocument, RTF, web and text files, old Office formats included.

**A finding is a lead, not proof.** It says that a copy exists, where it was seen and who had received the document. It does
not say who leaked it.

**Rewritten and translated text.** For handed-in files and public pages the server also looks for text that says the same in other words. It
compares which uncommon words stand near each other, in English, German, French, Spanish, Portuguese and Dutch. For translations it compares
names and numbers. Both give a *hint*, never a finding, because two people who write about the same subject share such words too. How often it
is right: [REWORDED_TEXT.md](REWORDED_TEXT.md).

### Getting a public copy removed
The administrator chooses the legal basis, reads the text and sends it; LeakTrace never sends it by itself. The request comes with a *proof*:
the log holds one hash over all fingerprints of each document, and the proof opens only those that stand on the page. The site can check
that this text was registered, and when the witnesses saw it, without learning the document's title, its other text or who received it. It does not
show who uploaded the page. LeakTrace keeps reading the page, and says when the copy is gone or has come back.

## 5. What the security team sees

The console has four workspaces. Every line in them is a stored record, and "recorded" is never shown as "verified".

- **Evidence Timeline:** what happened, in order. A long log shows its newest 2,000 entries and says so; choosing a person or a document searches all of it.
- **Attribution Graph:** which documents, people, receipts and findings belong together.
- **Cryptographic Inventory:** which algorithms are in use and until when.
- **Audit Workspace:** every entry of the log with the result of its check. **Checks** tests them all again.

**Evidence package:** from a finding or a document the team can save one file with the log entries, their proofs and the signatures. Somebody
else can check it without the server and its database. The check gives ten points, each *passed*, *failed* or *not checked*, and uses only
keys that person noted themself. It shows who received the document, never who leaked it.

A 3D view shows the log as a chain. Each look at a person's data by the security team is recorded on the analyst's own timeline.

## 6. Mail

Everybody on the server has an address such as `anna@leaktrace.internal`. It works only between people of this server.

- **Ordinary messages** are stored encrypted, but the server can read them. It compares them with the protected documents before delivery.
- **Sealed messages** are encrypted to the people addressed and signed by the sender. The server cannot read or compare them. It still
  sees who writes to whom, when, and how much.

## 7. Privacy

- Before anything is recorded from a device, the person sees the terms and privacy notice and chooses **I am 18 or older and I
  agree** or **I do not agree**. The notice follows the rules of the EU and India. No lawyer has reviewed it yet.
- Files that do not match are never reported. LeakTrace does not read chats, received mail, browsing, passwords or typing.
- **Stop and withdraw** ends the checks at once, also without a connection. Removing the app does the same.
- People can see their data in plain words in the app or the console, copy it, and ask to have it corrected or erased. After erasure the log still proves that it is complete, because it holds
  only a hash that no longer leads to the person.
- When the notice changes, everybody is asked again, and nothing is checked until they answer.
- Work accounts, personal copies, and sealed documents and mail are off until the administrator ticks them in the notice.

Details: [PRIVACY.md](PRIVACY.md).

## 8. How it is protected

| What | How |
|----------|----------|
| Signatures on receipts and the log | ML-DSA-87, a NIST standard made to withstand quantum computers |
| Document keys on their way to a person | ML-KEM-1024, HKDF-SHA-256 and AES-256-GCM |
| Documents, mail and found web pages on the server | AES-256-GCM |
| Links between apps and server | TLS 1.3, with a separate key for every device |
| The log | A hash tree with SHA-384, signed by witnesses. They can compare notes, which exposes a server that shows them different logs |
| Renewed evidence, and the signature on updates | SLH-DSA, which rests on hash functions only |

The server keeps its database and keys in one folder (`%LOCALAPPDATA%\LeakTrace` on Windows). Back this folder up, and keep it
private: whoever has it can read every document and message that is not sealed.

## 9. Updates

The project's signing key exists since 24 December 2026. Updates start once it is on GitHub and a version built with it is
installed ([INSTALL.md](INSTALL.md#updates)). Then it works like this:

1. A push to `main` on GitHub starts the build. It tests everything, makes the programs for all systems, installs and uses them once,
   and signs the list of files. If one check fails, nothing is published.
2. The server asks GitHub about every ten minutes, checks the signature and installs the new version.
3. Each app asks its own server, checks the signature again and updates itself. A phone does this about once an hour and must
   have been allowed to once.

So whoever can push to `main` decides what runs on every device. That right needs the same care as the server itself.

## 10. ECDAT and renewal

ECDAT searches Python, C/C++, Java and Go source code, compiled programs and container images for cryptography. It writes a
signed inventory (a CBOM in the CycloneDX 1.6 format) and marks algorithms that are broken or will not withstand quantum
computers, with the end dates from NIST where there are any.

The server uses such an inventory and the administrator's dates to see which receipts depend on an ageing algorithm. It
renews only those, before the date.

## 11. What it cannot do

| Limit | What helps, and what is still open |
|-----------|-----------------|
| **It cannot prove who leaked a file.** | A personal copy can point to one person's copy, or to two or three people who mixed theirs, if the document is long enough. The counting behind it is proven and machine-checked: as long as the witness is honest, in at most 1 of 1,000 documents is anybody named whose copy was not used, however many files are compared. That shows whose copy was used, not who passed it on. No cryptographer has reviewed it, and it was tried with simulated people only. Four or more people together, or rewriting the text, defeat it. |
| It cannot see copies on private devices, in chats or behind a sign-in, and must not. | People can hand in what they saw there, with a link also without an account. "Nothing found" is not proof that nothing leaked. |
| Rewritten or translated text is not a match. | The server gives a hint, for rewrites in six languages and for translations with names and numbers in them. It misses many translations, it can be wrong, and text rewritten by an AI model was not measured. |
| Whoever runs the server can read ordinary documents and mail. | Sealed ones they cannot read alone, and the server can be set to take only those. They still see who is involved and when. Guesses can be tested with the fingerprints, unless the document was added without them; then copies are not found. The app and the command line do not depend on pages from the server, the browser does. |
| Whoever has the database's password can delete it or put back an older copy. | A witness or an outside pin notices that. Anything they change in it, from a release to a role or a sign-in key, is noticed by the server, which does not act on it and tells the security team. |
| An end date does not take back a saved copy. | **Only look** hands out no file, and a code on each page leads from a photo back to the look it was taken at. A screen can still be photographed, and a scanner app removes the code. |
| Windows, macOS and Android warn at the first start. | The build can sign the programs once somebody has a publisher's certificate: [SIGNING.md](SIGNING.md). |

The full list is in the [threat model](THREAT_MODEL.md).

## 12. Where to go next

| You want to | Read |
|--------------|------|
| Install and use it | [INSTALL.md](INSTALL.md) |
| Connect Neon, Resend, Cloudflare, MongoDB or Google, or let people outside hand in copies | [SERVICES.md](SERVICES.md) |
| Get rid of the warnings at the first start | [SIGNING.md](SIGNING.md) |
| Know every module and its state | [MODULES.md](MODULES.md) |
| Try every function by hand | [TESTING.md](../TESTING.md) |
| Read the design in detail | [Architecture](review1/architecture.md) |
| Know what is new in the research, and what is not | [NOVELTY.md](NOVELTY.md) |

**In the code:** `src/leaktrace/` is LeakTrace, `src/ecdat/` is ECDAT, `android/` is the phone app, and `scripts/` builds the
programs and installers. `central.py` is the server; its first lines list every address it answers. Each push to GitHub runs
the tests on Linux and Windows, builds the programs for all systems, installs them and uses them once.
