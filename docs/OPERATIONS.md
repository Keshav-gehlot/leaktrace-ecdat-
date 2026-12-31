# Running a LeakTrace server

For whoever runs `leaktrace start` or `leaktrace serve`. Installing: [INSTALL.md](INSTALL.md). Optional services: [SERVICES.md](SERVICES.md).
How ready each part is: [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md).

## Backups
**A lost disk takes the log, the evidence and the signing keys with it. None of them can be made again.**

By hand, also while the server runs:

```bash
leaktrace backup D:\Backups\leaktrace.ltb
```

It asks for a passphrase of 12 characters or more, writes the database and the server's keys into one encrypted file, opens that file again and checks the
log in it. Only then it says that there is a backup. `leaktrace backup FILE --check` tries an old one again.

Once a day by itself:
1. In `services.txt`: `LEAKTRACE_BACKUP_FOLDER=` a folder on **another disk**, `LEAKTRACE_BACKUP_PASSPHRASE=` the passphrase. Start the server again.
2. In the console: **System Settings, Privacy**, tick the backups. This changes the privacy notice, so everybody is asked again. It has to be said, because
   **what was erased stays in the backups until they are deleted, 7 days later**.
3. **System Settings, Server** shows when the last one was made and whether something is wrong. If the passphrase is missing or shorter than
   12 characters, the server starts all the same, says so there and in its window, and makes no backup.

The newest 7 are kept. Only files with names like `leaktrace-20261226-145746.ltb` are ever deleted.

- **Keep the passphrase in a second place.** Without it nobody can open a backup, and it stands on the server's own disk.
- Whoever has a backup and the passphrase has the server's keys and all stored files. Treat it like the server itself.
- A backup you make by hand is not deleted by itself. Delete it after 7 days, or tell people that you keep it longer.
- With PostgreSQL only the keys are in the file. Use the backups of the service that runs the database, and keep both.
- `services.txt` is not in the file. Note its values somewhere safe.
- Files in the key folder that LeakTrace did not make, such as `.DS_Store` on a Mac, are left out and named.

## Restoring
```bash
leaktrace restore leaktrace.ltb --to C:\LeakTrace-restored
leaktrace start --home C:\LeakTrace-restored
```

It never writes over an existing folder. After a wrong passphrase, or with a damaged file, nothing stays behind and you can try again. Then:

1. **Never run the old and the restored server side by side.** Both would continue the same log in two ways.
2. **Erase again** what was erased after the backup was made.
3. **The witnesses refuse the restored log if they signed a later state.** For them the log lost entries, and that is what they are there to notice. The people who run them have to decide, not the server's administrator:
   ask for a written explanation, keep their old folder with its signed states as evidence, and start again with an empty folder. The people's apps show the same warning; each person settles it there or with `leaktrace keys --settle`.
4. What happened between the backup and the loss is gone from this log. The witnesses' last signed state and the pins at the outside stores still prove that it existed.

So make the backup right after the witnesses signed, if you make one by hand, and keep the time between two backups short.

## Is it running, and how fast
- `GET /health` answers `{"ok": true}` without a sign-in if the server and its database work, and 503 if the database is gone. It says nothing else.
- **System Settings, Server** (or `GET /ops` with the admin token) shows for each kind of request the time that half and that 95 of 100 of the newest 1,000 took, and how many failed. It is kept in memory only.
- A request that failed with a fault, or took longer than 2 seconds, writes one line of JSON to standard error: time, level, event, request number, kind of request, status, milliseconds. No names, document IDs, addresses or tokens.
  The same number is in the answer the person got. The text of an unexpected error follows in the server's window and can hold more: do not pass that part on unread.

## When a new version does not work
LeakTrace installs only higher version numbers, so that nobody can bring back an old one with a known fault. There is no automatic way back. Do this:
1. Set `LEAKTRACE_UPDATES=off` in `services.txt`, on the server only.
2. Install the version before by hand, or push a corrected version to `main`. The second is better: devices follow by themselves.
3. New versions so far only added tables and columns, so the version before can still read the database.

## Behind the internet
The console listens on this computer only. Put a proxy with a certificate in front if people have to reach it from outside. The proxy should also compress text (gzip or Brotli) and limit how many requests one address may send: LeakTrace sees only the proxy's address. On the server's own computer that address has no limit; a proxy on another computer has one share for everybody who is not signed in.

## Limits
- **Requests:** each person and each device may send 600 a minute, up to 300 of them at once. So may each address for requests without a valid sign-in; people who signed in at that address do not notice. Whoever sends more gets status 429 and the seconds to wait; the apps and the command line wait by themselves.
  Set another number with `LEAKTRACE_REQUESTS_PER_MINUTE` in `services.txt`; 0 switches the limit off. The administrator's token, requests without a sign-in from the server's own computer, and the console's own pages, scripts and fonts are not counted. The count is kept in memory only.
- **PostgreSQL:** all requests share one connection. So the server waits 30 seconds for a lock and 5 minutes for a statement, and notices a connection that was cut without a word after about a minute. It gives up a connection pooler that stays connected and never answers after 5.5 minutes, and the next request uses a new connection. In all these cases the request ends with status 503 and "try again", and nothing of it is stored. One exception: if only the answer to the last step got lost, the change is stored all the same, so look before you do it again. While no new connection works, requests end with 503 at once instead of waiting for each other. A server that is started then says so after 15 seconds and ends. This needs psycopg 3.3.6 or newer; after `git pull` run `pip install -e ".[postgres]"` once.
- LeakTrace also limits sign-ins with a password, the number and size of handed-in copies, and the size of every request.
