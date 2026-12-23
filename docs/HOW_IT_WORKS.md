# How LeakTrace works

LeakTrace protects an organisation's confidential documents. It records who received which document in a way that nobody
can quietly change later, and it looks for copies that turn up where they should not be. ECDAT, its second part, finds out
which cryptography a system uses, so that the evidence can be renewed before an algorithm becomes unsafe.

This page explains the whole application for readers who are new to it. As of 23 December 2026 it is a test version and a
research project of SRMIST, not a finished product.

## 1. The parts

![The parts of LeakTrace](diagrams/parts.png)

| Part | What it is | Who uses it |
|-----|--------------|--------|
| **LeakTrace Server** | One program on one computer of the organisation. It keeps the documents, the rules, the log and the findings. | The administrator starts it |
| **Web console** | The pages the server shows in a browser. What you see depends on who signs in. | Administrator, every person, security team |
| **LeakTrace Agent** | The app on people's computers and Android phones. It looks for copies in agreed folders and has LeakTrace's mail. | Every person who agreed |
| **Witness** | A small program that checks the server's log and signs it. Best run by somebody else than the administrator. | An independent person or department |
| **ECDAT** | A scanner that lists the cryptography in source code, programs and container images. | Whoever looks after the systems |

## 2. The life of a document

1. **Add it.** The administrator adds a document. The server encrypts it and makes a *fingerprint*: a list of numbers
   calculated from short pieces of the text. The text cannot be read back from the numbers, but somebody who has them can
   test a guess.
2. **Decide who may open it.** It can be shared with a role, a group or one person, with or without an end date.
3. **Open it.** Every opening gives a signed *receipt*: which document, which session, when. A refused try is recorded too.
4. **Record it.** The receipt goes into the *log*. The log can only grow. If anybody changes or removes an old entry, the
   check of the log fails.
5. **Have it witnessed.** Witnesses compare the log with what they saw last time and sign it only if it has just grown. Until
   enough of them have signed, the console shows the record as "Pending".
6. **Look for copies.** The apps, the public web watch and connected work accounts compare what they see with the fingerprints.
7. **Follow up.** A match becomes a *finding*. The security team gets an alert, looks at it, writes notes and closes it.
8. **Keep it valid.** Before an algorithm reaches its end date, the receipts that depend on it are signed again with another one.

## 3. Opening a document with proof

A document can be opened directly in the console, which gives a receipt signed by the server. The stronger way is a
**key request**, where the person signs too:

![How a document key is released](diagrams/opening.png)

- The person's keys are made in their own browser and stay there under a passphrase. The server knows only the public halves.
- The administrator can make key requests the only way to get documents. The administrator can still release a document
  directly; that is recorded as well.
- A receipt without the person's own signature supports an investigation, but not an accusation.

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
| LeakTrace's own mail | Text and files before delivery. Nothing is delivered if somebody it is addressed to may not open the document. | With every message |
| Handed-in copies | Files, saved mails, zips and, with Tesseract installed, photos and scans | When somebody hands one in |

It reads PDF, Word, PowerPoint, Excel, Access, OpenDocument, RTF, web and text files, old Office formats included.

**A finding is a lead, not proof.** It says that a copy exists, where it was seen and who had received the document. It does
not say who leaked it.

## 5. What the security team sees

The console has four workspaces. Every line in them is a stored record, and "recorded" is never shown as "verified".

- **Evidence Timeline:** what happened, in order.
- **Attribution Graph:** which documents, people, receipts and findings belong together.
- **Cryptographic Inventory:** which algorithms are in use and until when.
- **Audit Workspace:** every entry of the log with the result of its check. **Checks** tests them all again.

A 3D view shows the log as a chain. Each look at a person's data by the security team is recorded on the analyst's own timeline.

## 6. Privacy

- Before anything is recorded from a device, the person sees the terms and privacy notice and chooses **I am 18 or older and I
  agree** or **I do not agree**. The notice follows the rules of the EU and India. No lawyer has reviewed it yet.
- Files that do not match are never reported. LeakTrace does not read chats, received mail, browsing, passwords or typing.
- **Stop and withdraw** ends the checks at once, also without a connection. Removing the app does the same.
- People can see, copy, correct and erase their data. After erasure the log still proves that it is complete, because it holds
  only a hash that no longer leads to the person.
- When the notice changes, everybody is asked again, and nothing is checked until they answer.

Details: [PRIVACY.md](PRIVACY.md).

## 7. How it is protected

| What | How |
|----------|----------|
| Signatures on receipts and the log | ML-DSA-87, a NIST standard made to withstand quantum computers |
| Document keys on their way to a person | ML-KEM-1024, HKDF-SHA-256 and AES-256-GCM |
| Documents, mail and found web pages on the server | AES-256-GCM |
| Links between apps and server | TLS 1.3, with a separate key for every device |
| The log | A hash tree with SHA-384, signed by witnesses |
| Renewed evidence | SLH-DSA, which rests on hash functions only |

The server keeps its database and keys in one folder (`%LOCALAPPDATA%\LeakTrace` on Windows). Back this folder up, and keep it
private: whoever has it can read the documents.

## 8. ECDAT and renewal

ECDAT searches Python, C/C++, Java and Go source code, compiled programs and container images for cryptography. It writes a
signed inventory (a CBOM in the CycloneDX 1.6 format) and marks algorithms that are broken or will not withstand quantum
computers, with the end dates from NIST where there are any.

The server uses such an inventory and the administrator's dates to see which receipts depend on an ageing algorithm. It
renews only those, before the date.

## 9. What it cannot do

- **It cannot prove who leaked a file.** A mark hidden in each person's copy exists only as a research prototype. No
  cryptographer has reviewed it, and removing the letter spacing from the file removes the mark.
- It cannot see copies outside the places in section 4, for example on private devices, in chats or behind a sign-in. "Nothing
  found" is not proof that nothing leaked.
- Text that was reworded completely is not recognised.
- Whoever runs the server computer can read what is stored on it, LeakTrace's mail included.
- An end date stops new openings. It does not take back copies people already saved.
- The programs are not signed by a known publisher, so Windows and macOS show a warning at the first start.

The full list is in the [threat model](THREAT_MODEL.md).

## 10. Where to go next

| You want to | Read |
|--------------|------|
| Install and use it | [INSTALL.md](INSTALL.md) |
| Connect Neon, Resend, Cloudflare, MongoDB or Google | [SERVICES.md](SERVICES.md) |
| Know every module and its state | [MODULES.md](MODULES.md) |
| Try every function by hand | [TESTING.md](../TESTING.md) |
| Read the design in detail | [Architecture](review1/architecture.md) |
| Know what is new in the research, and what is not | [NOVELTY.md](NOVELTY.md) |

**In the code:** `src/leaktrace/` is LeakTrace, `src/ecdat/` is ECDAT, `android/` is the phone app, and `scripts/` builds the
programs and installers. `central.py` is the server; its first lines list every address it answers. Each push to GitHub runs
the tests on Linux and Windows, builds the programs for all systems, installs them and uses them once.
