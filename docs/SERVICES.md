# Optional services

LeakTrace needs none of these. Each one is switched on by filling in its lines in `services.txt`, which
`leaktrace start` makes on its first start in the LeakTrace folder (Windows: `%LOCALAPPDATA%\LeakTrace\services.txt`).
Take the `#` away from a line, fill it in, save, and start the server again. `leaktrace serve` reads the same
names from the environment. The values work like passwords: never send or commit that file.

| Service | What LeakTrace uses it for | What it gets to see |
|---|---|---|
| [Neon](https://neon.tech) (PostgreSQL) | the server's database, instead of a file on one computer | **everything in the database**, names included; shared files stay encrypted with a key it does not have |
| [Resend](https://resend.com) | alert mails about new findings | the addresses you send to, a document ID, an alert number |
| [Cloudflare D1](https://developers.cloudflare.com/d1/) | proof outside the server of what the log looked like, and when | hashes only |
| [MongoDB Atlas](https://www.mongodb.com/atlas) | the same proof at a second company | hashes only |
| [Firecrawl](https://www.firecrawl.dev) | the web search of the public web watch | the words you search for; never a document |
| [Google](https://console.cloud.google.com) (Gmail, Drive), or your own mail server | looking for copies in work accounts that people connect themselves | that LeakTrace reads these accounts; never a protected document |
| A folder of yours | daily encrypted backups: `LEAKTRACE_BACKUP_FOLDER`, `LEAKTRACE_BACKUP_PASSPHRASE` ([OPERATIONS.md](OPERATIONS.md)) | nothing without the passphrase |
| Three.js | the 3D view of the log at `/3d` | nothing; it is part of LeakTrace and loads nothing from the internet |

## Neon: the database
1. In the Neon console open the project, choose **Connect**, turn **Connection pooling** off, and copy the connection string.
2. `LEAKTRACE_DB=` that string. A string for another computer without `sslmode` is used with encryption anyway.
3. Start the server. It makes its tables itself and prints `Database: PostgreSQL at ...`, never the password.

- Nothing is moved over: the server starts with an empty log there. The old `leaktrace.db` stays where it is.
- **Keep the folder `leaktrace-keys`.** Without it nobody can open the stored files or continue the log.
- Neon closes connections that are idle for some minutes. The server connects again by itself. A change that was cut
  off halfway is undone as a whole and answered with an error (503), so the sender can try again.
- Personal data then sits at another company. Sign its data processing agreement, choose the region, and name it in
  the privacy notice under "Others who see the data" and "Sent to other countries". The console warns until you do.

## Resend: alert mails
1. Make an API key with sending access only: `LEAKTRACE_RESEND_KEY=`.
2. `LEAKTRACE_ALERT_MAIL_TO=` one or more addresses, separated by commas.
3. `LEAKTRACE_ALERT_MAIL_FROM=` an address on a domain you verified at Resend. Without it, Resend's test sender is
   used, and that one [only reaches the owner of the Resend account](https://resend.com/docs/knowledge-base/403-error-resend-dev-domain).

The mail says that a possible copy of a document was found and that a match is no proof. Who it is about is only in
the console. It can be used together with a chat webhook (`LEAKTRACE_ALERT_URL`).

## Cloudflare D1 and MongoDB: proof outside the server
About once an hour the server signs its log, extends a hash chain over all signed states (`anchor.py`) and gives the
chain's length and value to each store, which writes its own time next to it.

- **Cloudflare:** `LEAKTRACE_CLOUDFLARE_D1=ACCOUNT_ID/DATABASE_ID` and `LEAKTRACE_CLOUDFLARE_TOKEN=` a token with
  only **Account > D1 > Edit**. The server makes the table and two rules that refuse changing or deleting a row.
- **MongoDB:** `LEAKTRACE_MONGODB=mongodb+srv://...` for a database user who may only read and write the database `leaktrace`.

The console then shows, under **Proof outside this server**, whether the log still fits what is held there, and
**Verify a receipt** says since when a store has held it. If somebody rewrites the log or puts back an old copy of
the database, it no longer fits.

What this does not prove:
- The owner of the store's account can still delete the table or the database. The proof is independent only if
  somebody other than the server's administrator owns that account.
- The console shows what the store answered to this server. For a dispute, read the rows from the store itself.
- A store shows that a log state existed at a time, not that what the log says is true.

**Reading the pins without the server:** give somebody who does not run the server a key of their own that may only read (Cloudflare: **Account > D1 > Read**; MongoDB: a user
with the role `read` on this database). They put it into the same two or three variables on their own computer and run `leaktrace pins`. The result, `pins.json`, is what
`leaktrace verify --package … --pins pins.json` compares an evidence package with.

## Firecrawl: web search for the public web watch
`LEAKTRACE_FIRECRAWL_KEY=` your API key. **Evidence Management**, **Public web** then offers **Web search**. The words you type go to
Firecrawl, which answers with addresses. LeakTrace reads those pages itself, by the same rules as every other page.

- Use words that give nothing away: no passage of a protected document, no person's name.
- Each search uses credits of your Firecrawl account (2 for every 10 addresses when this was written), at every visit.
- Whole sites and single pages need no key and no other company.

## Google mail and Drive accounts
People can connect their own **work** account, so that the mail they send outside and the Drive files that outsiders can open are
compared with the protected documents. You need an OAuth client of your organisation (menu names as of December 2026):

1. In the [Google Cloud console](https://console.cloud.google.com) make a project and enable the **Gmail API** and the **Google Drive API**.
2. Set up the consent screen. With Google Workspace choose **Internal**. Without it only **External** in **Testing** is practical:
   you name each test user (100 at most), and [every permission ends after 7 days](https://developers.google.com/identity/protocols/oauth2#expiration),
   so people have to connect again each week. Publishing such an app to everybody needs Google's review, because both permissions are "restricted".
3. Create an OAuth client of the type **Web application**. As authorised redirect address enter exactly what the console shows under
   **System Settings**, **Connected accounts**, for example `http://127.0.0.1:8750/`.
4. Fill in `LEAKTRACE_GOOGLE_CLIENT_ID=` and `LEAKTRACE_GOOGLE_CLIENT_SECRET=`. If people open the console at another address, also
   `LEAKTRACE_CONSOLE_URL=https://...`; Google accepts plain http only for the computer itself.
5. Start the server again and switch it on in the privacy notice: [INSTALL.md, section 10](INSTALL.md#10-connect-work-mail-and-google-drive).

**Another mail server:** `LEAKTRACE_IMAP_HOST=imap.example.org` (TLS, port 993 unless you add another). People then enter their work
address and an **app password**, never their normal one. Not possible where the provider allows only its own sign-in, such as Microsoft 365.

- LeakTrace asks for two permissions, read mail and read Drive. Google cannot limit them further, so LeakTrace limits itself: which messages
  and files it opens is in [PRIVACY.md](PRIVACY.md#connected-work-accounts).
- The permission is stored encrypted. Whoever has the database **and** the folder `leaktrace-keys` could use it: protect both.
- For a first try with a private address, enter that one exact address instead of a domain. Whole public domains such as gmail.com are refused.
- Shared drives, received mail and Microsoft 365 are not looked at.

## Links for people without an account
**Evidence Management**, **Hand in a copy** makes links with which people outside can hand in a copy they saw. Without anything else such a link
works only on the server's own computer. To let people outside in:

1. Set `LEAKTRACE_HAND_IN_URL=https://report.example.org`, the address people will see, and start the server again. It now opens a second
   door at `http://127.0.0.1:8752` (another port with `LEAKTRACE_HAND_IN_PORT=`) that has **only this page**: no console, no sign-in, no documents.
2. Let a web server with a certificate, or a tunnel such as Cloudflare Tunnel, lead that address to port 8752. **Never to port 8750**, which is the console.
3. Let it pass uploads of 32 MB, and switch off its record of network addresses.

Whoever has a link can hand in 30 files an hour; at most 60 wait to be compared. The secret part of a link stands after the `#`, so it is in no
server's list of visits. This was tried on one computer only, not behind a public address.

## Updates and showing documents
- `LEAKTRACE_UPDATES=off` stops automatic updates for the server and everybody's devices. The server otherwise asks GitHub every ten
  minutes; GitHub sees its internet address. Devices ask only their own server. How updates are switched on: [INSTALL.md](INSTALL.md#updates).
- Documents that people may only look at need nothing extra in the installed programs. From source: `pip install -e ".[view]"`. With
  [LibreOffice](https://www.libreoffice.org) on the server's computer Office files keep their layout.

## The log in 3D
Console, **See the log in 3D**, or `/3d` after signing in as administrator. Every block is a log entry, every ring a
signed state, every knot on a pillar a state held outside. It shows kinds of entries only, no names. The same data is
in a table below it.

## What was tested, and what not (23 Dec 2026)
| Part | Tested | Not tested |
|---|---|---|
| Neon | the server on PostgreSQL 16, also with the connection cut between and during changes; the server's tables made on a Neon project (PostgreSQL 17) | the server itself connected to Neon |
| Resend | the request against Resend's documentation; retries, refusals, no key or name in messages | a mail that was really sent |
| Cloudflare D1 | the statements on a real D1 database, which refused to delete a row; the whole flow against SQLite, which D1 is built on | the server itself connected to D1 |
| MongoDB | the whole flow on a real MongoDB 8 | an Atlas cluster |
| Google | the requests against Google's documentation, with a stand-in for sign-in, Gmail and Drive | a real Google account |
| Mail server | the whole flow on a real Dovecot 2.3 server with TLS | a provider's server |
| Firecrawl | the request against Firecrawl's documentation, with a stand-in for the service | a real search |
