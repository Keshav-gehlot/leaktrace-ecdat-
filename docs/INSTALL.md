# Install and run LeakTrace (no Python needed)

These are test builds. They are not signed by a known publisher, so Windows, macOS and Android warn
before the first start ([what would change that](SIGNING.md)). Use them only on your own devices or ones your organisation manages.

| Installer | Runs on | How to install |
|---|---|---|
| `LeakTrace-Setup.exe` | Windows 10/11, 64-bit | Double-click. "Windows protected your PC": **More info**, **Run anyway**. Needs no administrator |
| `LeakTrace-arm64.pkg` | Mac with Apple silicon | Double-click. When macOS refuses: **System Settings**, **Privacy & Security**, **Open Anyway**. Asks for your password |
| `leaktrace-agent_amd64.deb`, `leaktrace-server_amd64.deb` | Ubuntu 22.04, Debian 12 or newer | `sudo apt install ./leaktrace-agent_amd64.deb` in the folder of the file |
| `leaktrace-agent.x86_64.rpm`, `leaktrace-server.x86_64.rpm` | Fedora and similar | `sudo dnf install ./leaktrace-agent.x86_64.rpm` |
| `LeakTrace-Android.zip` | Android 8 or newer, 64-bit | `LeakTrace-Agent.apk`, section 3 |

**Agent** is the device app for each person's computer. **Server** has the console and is needed on one computer only.
Windows and macOS ask which of the two you want; choose both to try LeakTrace on one computer. They are in the start menu,
the Applications folder or the application list afterwards. There is no version for Macs with an Intel processor (the
cryptography library no longer supports them) and none for iPhones (iOS lets no app check other apps' files in the background).

**Update:** run the newer installer on top; nobody has to enrol again. LeakTrace can also update itself: [Updates](#updates).
**Remove:** in Windows under **Settings**, **Apps**; on a Mac drag the apps to the Trash and empty it (the server's program is
`/usr/local/bin/leaktrace`); on Linux `sudo apt remove leaktrace-agent leaktrace-server` or the same with `dnf`. Removing the agent stops the checks and
withdraws the person's agreement at the server, within about a minute. The server's database and keys stay on the computer,
because they are evidence: Windows `%LOCALAPPDATA%\LeakTrace`, Mac and Linux `~/.local/share/LeakTrace`.

`LeakTrace-Windows.zip`, `LeakTrace-macOS.zip` and `LeakTrace-Linux.zip` hold the same programs without an installer.
For many computers at once: `LeakTrace-Setup.exe /VERYSILENT /COMPONENTS=agent`. Each person still gets a code and the notice.

## 1. Start the server (on one computer)
1. Open **LeakTrace Server** (or double-click `leaktrace.exe` from the zip, in a folder where it can stay).
2. The firewall asks once. Allow **private networks**, or phones and laptops cannot connect.
3. The console opens in the browser. On Windows and a Mac you are signed in as the administrator already. On Linux copy the admin token from the
   server's window: leave **LeakTrace address** empty and paste it into **Password or token**. To open the console again later, start
   **LeakTrace Server** once more; the server that runs goes on. Leave its window open.
4. Open **System Settings**, **Privacy** and fill in the notice first (organisation and contact). Nobody can connect before that.
5. Add a person under **System Settings**, **People**, and a document under **Evidence Management**, **Add a document**.
6. Start a witness, or every record stays "Pending". Open PowerShell in the folder of `leaktrace.exe` (after the installer: `cd "$env:LOCALAPPDATA\Programs\LeakTrace"`) and run, with your token:

   ```powershell
   $env:LEAKTRACE_ADMIN_TOKEN = "PASTE-THE-ADMIN-TOKEN"
   ```
   ```powershell
   .\leaktrace.exe cosign --server http://127.0.0.1:8750 --keys "$env:LOCALAPPDATA\LeakTrace-Witness" --name w1 --register --every 30
   ```
   Leave that window open: the witness looks every 30 seconds and signs what was added. After a restart, run the second line
   again **without** `--register` (no token needed). A witness checks that the log only grew. On your own computer it shows
   how it works; it is independent only when somebody else runs it.

If you ran LeakTrace before 22 Dec 2026, the server refuses the old database, because names could
not be erased from it. Move `%LOCALAPPDATA%\LeakTrace\leaktrace.db` away and start again.

**Before you use it for real, set up backups:** [OPERATIONS.md](OPERATIONS.md). A lost disk takes the log and the signing keys with it.

## 2. Connect a Windows computer
1. In the console: **System Settings**, **Devices**, choose the person, name the device, **Add device**, **Copy code**.
   The code works like a password and is shown once.
2. On that computer (it can be the same one), open **LeakTrace Agent** and paste the code.
3. The terms and privacy notice opens. Nothing is checked before you choose **I am 18 or older and I agree**.
4. It now checks Downloads, Documents, Desktop and cloud folders about every half hour, also after
   you close the window or restart. It pauses on battery. **Check now** checks at once.
   When mail or a document has come, the computer says so, without names or titles.
5. To stop: open the app, **Stop and withdraw**.

Without the installer: do not move the exe while it is active, because LeakTrace takes that as its removal and withdraws.

## 3. Connect an Android phone
1. The phone must be on the same Wi-Fi as the server. Copy `LeakTrace-Agent.apk` to it, open it, and
   allow the installation.
2. Add a device in the console and scan the QR code with the phone's camera. If it offers to open LeakTrace, the code is filled in.
   Otherwise **copy the text** and paste it into the app.
3. Read and answer the notice.
4. Tap **Allow access to files** and turn on **Allow access to manage all files**. LeakTrace opens
   only Download and Documents.
5. It checks about once an hour, also after a restart, while the battery is not low. A note in the
   notification area shows that it is active, and another one tells you if it lost its file access.
6. **Documents** opens files on the phone itself and asks where to save them. A copy you save in Download or Documents is a copy
   LeakTrace finds and reports, as on a computer.
7. To stop: open the app, **Stop and withdraw**, then uninstall it. Save a backup of your keys first if you have sealed mail (section 9).

A test build made without the project's own key has a different signature each time: uninstall the old one first and add the device again.
**From 2027** Google blocks apps from makers it does not know, country by country. Then the app must be registered or installed with a cable: [SIGNING.md](SIGNING.md#android-needed-soon).

## 4. See what was found
The console shows findings on the person's **Timeline**, and as **Alerts** for a person with the
role `soc`. A finding means "a matching file was seen", never "this person leaked it".

The administrator and the security team also have **Evidence Timeline**, **Attribution Graph**, **Cryptographic Inventory**
and **Audit Workspace** in the console. "Pending" means recorded but not yet signed by enough witnesses; it turns to "Verified" after
they sign (step 6 of section 1). **Audit Workspace**, **Checks** tests every record again.

In a log of more than 2,000 entries, Timeline and Audit show the newest 2,000 and say so. Choose a person or a document in the filters to search the
whole log for them. Searching for words covers only what is loaded; **Load older records** adds more.

**To hand the evidence to somebody else,** open a finding or a document in **Evidence Timeline** and choose **Make package**. The file (`.ltp`) can be checked without
this server and its database, on any computer that has `leaktrace` (from the server package or its zip):

1. At the beginning, not when there is a dispute: `leaktrace trust --server http://SERVER:8750`. It writes the public keys to `trust.json`. Compare them with the people
   who run the server and the witnesses, and keep the file.
2. If the log is also held outside ([SERVICES.md](SERVICES.md)): `leaktrace pins`, run by somebody who does not run the server. It reads the outside stores directly.
3. Check: `leaktrace verify --package finding-12.ltp --trust trust.json --pins pins.json --k 2`

Every point ends as *passed*, *failed* or *not checked*. The file holds names, so pass it on only to people who may see them. `leaktrace package --to NUMBER` encrypts it
to one person's own key. It shows who received the document, never who leaked it.

## 5. Send files with LeakTrace mail
Everybody gets an address such as `anna@leaktrace.internal` when they are added. It works only between people of this
server, not with Gmail or Outlook. Open **Mail** in the app. In the console, a person signs in with the token the administrator
made for them (**System Settings**, **People**, **New token**), and can then set a password and sign in with address and password. A protected document reaches only people who may
open it. The server compares files before delivery, so ordinary messages are not encrypted from end to end; for that see
[Sealed documents and mail](#13-sealed-documents-and-mail). The apps tell you when new mail has come; the phone looks about once an hour.

## 6. Hand in a copy somebody saw elsewhere
LeakTrace does not look into chats or private accounts. Whoever sees a copy there can hand it in: **Hand in a copy** in the app or the
console, or on the phone **Share** in the chat app and then **Hand in to LeakTrace**. A whole folder at once: `leaktrace.exe report --server http://127.0.0.1:8750 --source "mail export" FOLDER`
(set `LEAKTRACE_ADMIN_TOKEN` first). Saved mails (`.eml`, `.msg`) and zips are opened. Photos, screenshots and
scans are read only if [Tesseract](https://tesseract-ocr.github.io/tessdoc/Installation.html) is installed on the server.

**People without an account**, such as a supplier or a former colleague: **Evidence Management**, **Hand in a copy**, **Links for people without an account**.
Make a link and give it to them. It works only on the server's own computer until you set a public address:
[SERVICES.md](SERVICES.md#links-for-people-without-an-account).

## 7. Watch public web pages for copies
In the console: **Evidence Management**, **Public web**, **Add to the list**. Choose a whole site, one page or file, or a web
search, and how often it is read. LeakTrace then reads it by itself while the server runs.

- Check the site's terms of use first; the console asks you to confirm it. `robots.txt` alone is not permission.
- A copy, or a passage of about 90 words or more inside a longer page, becomes a finding. The page is kept encrypted,
  because it may be gone tomorrow. **Save the copy** gives it to you: open it only on a computer meant for that.
- **Why** next to a visit says what was not read. Common reasons: `robots.txt` closes the page, a sign-in is needed, or the
  page is built with JavaScript, which LeakTrace does not run.
- It never signs in and does not read private groups, chats or accounts. Many social networks and paste sites close their
  pages to automated readers; LeakTrace then stays out.

**Getting a copy removed.** The same page lists every copy with its state.
1. **Ask for removal:** choose the basis (the site's own rules, the EU's Digital Services Act, US or Indian copyright law), fill in the
   form and read the text. You make its statements, so ask a lawyer when you are not sure. LeakTrace does not send it.
2. Send the text **and the proof** through the site's report or abuse page. Then choose **I sent it**.
3. LeakTrace keeps reading the page. It shows **No longer on the page** when the copy is gone, and a new finding if it comes back.
4. **Find more copies** gives you search words from the text that is public already. **Whose wording?** appears for documents given out as
   personal copies: the result is a lead, not proof.

The site checks the proof without your server: `leaktrace verify --notice proof-12.json --page page.html --trust trust.json --k 1 --uploaded 2026-12-20`.
It needs the keys of your witnesses, from the witnesses themselves.

## 8. Share with a group, or until a date
**System Settings**, **Groups**: make a group and add people; a membership can end by itself. **Evidence Management**,
**Sharing**: share a document with a role, a group or one person, with or without an end. When the time is over, the document
no longer opens, also not from an old mail. A copy that somebody already saved cannot be taken back.

To avoid saved copies, choose **only look at it here** under **They may**. The person then sees pages as pictures with their name on
them, and no file leaves the server. On a computer use **Documents** in the app, on the phone **Documents** as well: on Windows and Android the page
is left out of screenshots. A screen can still be photographed. Each page has a code; hand in the photo, or type the code under
**Hand in a copy**, and the console shows which look it belongs to ([how often that works](LOOK_ONLY_CODES.md)). Office files keep their layout if LibreOffice is
installed on the server's computer; otherwise the plain text is shown.

## 9. Give out a document only after witnesses have signed
A person opens **Key requests**, makes keys once (they stay in that browser, locked with a passphrase; **save the backup**), and
asks for a document. The request is signed and logged. When enough witnesses have signed the log, **Get the key and open**
decrypts the document in the browser. The witness of section 1 must be running, or requests stay "waiting".

**The app is the safer way:** **Documents**, **Open**, on a computer or a phone. It makes the keys itself, keeps them there and checks everything before it opens the
document, without a page from the server. Sealed mail from before a key was made cannot be opened with it. People who already know your keys are told when a new
one appears, and should ask you about it.

**The same keys on every device:** **Documents**, **My keys**, **Save a backup**, with a passphrase of 12 characters or more. On the other device, or under
**Key requests** in the browser, bring it in with the same passphrase. Do this before you lose a device: without a backup, mail that was sealed for its keys is lost.

**Receipts** in the app shows what you signed for and whether the server's log really holds it. The app also notes the keys of the server and the witnesses at the first
contact and follows the log. If something does not fit, it says so in red and opens nothing. Save the evidence, and ask your administrator in person or by phone. Only when they can
explain it, for example with a restored backup, choose **My administrator has explained it**.

- Under **Evidence Management**, **Key requests**, the administrator can allow this way only. Then nothing opens directly any more.
- Browsers allow this only on the server's own computer or over https ([TLS_DEPLOYMENT.md](TLS_DEPLOYMENT.md)). Elsewhere:
  `leaktrace keys` and `leaktrace open --keys`, while direct opening is allowed.

**Several witnesses should compare notes.** A dishonest server could show each witness another log, and each of them alone would see nothing wrong. Give each one a place
that all of them can read, such as a shared folder that the server's administrator does not control:

```bash
leaktrace cosign --server http://SERVER:8750 --name w1 --every 30 --share SHARED_FOLDER --compare SHARED_FOLDER
```
`--compare` also takes https addresses. A witness that finds two logs keeps both signed states as proof and stops signing. A note holds only the state of the log, nothing about people.

## 10. Connect work mail and Google Drive
LeakTrace can look for protected documents in the mail people send outside and in Drive files that outsiders can open.
It is off until all three steps are done:

1. The administrator enters a Google client or the organisation's mail server: [SERVICES.md](SERVICES.md#google-mail-and-drive-accounts).
2. **System Settings**, **Privacy**: tick mail, Drive or both, enter your organisation's mail domains, and save. Everybody is
   asked to read and answer the new notice.
3. Each person decides for themself: **You**, **Work accounts**, **Connect with Google**. **Disconnect** ends it at once.

LeakTrace only reads. It looks about every 15 minutes, first at who a message or file goes to, and opens it only if that is
somebody outside your domains. It never opens received mail. Work accounts only: private ones are refused.

## 11. Optional: online database, alert mails, proof outside the server, web search
Open `%LOCALAPPDATA%\LeakTrace\services.txt` with Notepad (the first start makes it), fill in the lines you want and start
the server again. [SERVICES.md](SERVICES.md) explains Neon, Resend, Cloudflare D1, MongoDB, chat webhooks, the web search (Firecrawl) and work accounts at Google.
**See the log in 3D** in the console needs no setting.

Sections 12 and 13 use the command line. On Windows open PowerShell in the folder of `leaktrace.exe` (section 1, step 6) and write `.\leaktrace.exe` instead of `leaktrace`.

## 12. Personal copies (experimental)
Each person gets the document in a slightly different wording, so that a copy found later can be compared with what everybody received.
Word and plain text, English wordings, numbers and dates built in, others by hand.

1. **System Settings**, **Privacy**: tick personal copies and save. Everybody is asked to answer the new notice.
2. Keep the witness of section 1 running: it draws the wordings, and the server never learns them.
3. **Evidence Management**, **Personal copies**: choose the document, **Show the places**, and keep only places where both wordings mean the same.
4. A person opens it in the app under **Documents**, or with `leaktrace keys` once and then `leaktrace open --keys FOLDER`. The browser cannot do this.
5. Found a copy? **Compare a copy you found** on the same page. The witness first gives the file a number, then answers in the round after. Every file counts,
   also when nothing fits, and later ones need a better fit ([why](COUNTED_COMPARISONS.md)).

A fit is a lead to one person's copy, not proof of who passed it on. No cryptographer has reviewed the method. Rewriting the
text removes the mark. With 111 places, about 6,300 words, two people who mix their copies are still found, with 379 places,
about 21,500 words, three. If the answer names several people, each of them explains places in the file that the others cannot
([what is proven](PERSONAL_COPIES_PROOF.md), [what was measured](PERSONAL_COPIES.md), [testing it with real people](PERSONAL_TEST.md)).

## 13. Sealed documents and mail
The server's operator cannot read these alone. Tick sealed documents and mail under **System Settings**, **Privacy** first.

**A document**, on the owner's computer, with a witness that has run at least once:

```bash
leaktrace trust --server http://127.0.0.1:8750
```
```bash
leaktrace add REPORT.docx --doc report-1 --role staff --sealed --server http://127.0.0.1:8750
```

The first command stores the server's and the witnesses' keys in `trust.json`; compare them once with the witness, by phone for example. The second
one needs `LEAKTRACE_ADMIN_TOKEN`. People then open the document with a key request (section 9), and the witness must be running.
It cannot be shown as "only look" or given out as a personal copy. In the app, **Documents** opens it too.

**A message:** press **Seal it** when you write in the app or tick it in the console, or use `leaktrace mail --to ADDRESS --file FILE --seal --keys FOLDER`. Both sides need keys
(**Documents** in the app, **Key requests** in the console, or `leaktrace keys`). About 16 MB of files fit. Phones open sealed messages and documents too.

**Nothing but sealed:** the second tick in the notice makes the server refuse new documents and mail that are not sealed. What is there already stays as it is.

## Updates
LeakTrace installs each new version by itself after a push to `main`, **as soon as the project's signing key is on GitHub**. The key was made on
24 December 2026 (`scripts/update.pub` is its public half), so step 1 is done. Whoever looks after the repository does the rest once:

1. Make the key, in the project's folder. The file belongs outside it, in a folder that is not shared or synchronised:

   ```bash
   python scripts/update_key.py new <private folder>/leaktrace-update-key.json
   ```
2. On GitHub: **Settings**, **Environments**, `release` (the first build on `main` made it). First allow only the branch `main` under **Deployment branches**, then
   **Add environment secret**: name `LEAKTRACE_UPDATE_KEY`, content: the whole file.
3. Keep the file somewhere safe outside the computer, and never commit or send it. **If it is lost, everybody has to install LeakTrace again by hand.**
4. Commit `scripts/update.pub`, push to `main`, and install that version once everywhere. From then on it goes by itself.

A phone asks once more: open the app and tap **Allow automatic updates**. To switch updates off, put `LEAKTRACE_UPDATES=off` into `services.txt`.
A program from a zip does not update itself. An update is installed only if every check on GitHub passed and the signature fits.

## If the console says that the database was changed from outside
LeakTrace marks everything it stores about people, rights, documents and settings. It does not act on a row whose mark does not fit, and tells the security team.

1. On the server's computer, stop the server and see what is concerned: `leaktrace records` (from the zip: `leaktrace.exe records`).
2. Find out who changed the database. If it was not you, put back a backup from before.
3. If the tables are right as they are now, accept them: `leaktrace records --accept`. The log keeps a record of it. Changed log records cannot be accepted.

You need step 3 also after using an older LeakTrace version on the same database, because it writes no marks.

## Your own data
**See my data** in the app shows in plain words what is recorded about you; the whole of it can be saved as a file. **Ask the organisation** sends one of five
requests: a copy, a correction, erasure, an objection or a complaint. The administrator answers under **System Settings**, **Privacy**, and the answer appears under **See my data**.

## If something does not work
- **"cannot reach the LeakTrace server"**: the server must be running, on the same network, and
  allowed in its firewall. If the server's address changed, add the device again. Guest Wi-Fi often
  keeps devices apart.
- **An address other than the shown ones**: start `leaktrace.exe start --address NAME-OR-IP`.
- **No network at all wanted**: `leaktrace.exe start --no-devices`.
