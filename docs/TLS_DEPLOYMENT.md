# Putting the central server behind TLS

`leaktrace start` (and the exe) needs none of this: devices on the local network connect to port 8751 over TLS 1.3 with a key of their own, carried in the enrolment code. That 256-bit key goes into the session keys, so traffic recorded today stays closed to somebody who later breaks only the key exchange. The steps below are for a server that people reach over the internet.

`leaktrace serve` speaks plain HTTP and listens on 127.0.0.1. Tokens and files must never cross a network that way, so a reverse proxy on the same machine ends TLS. The agent and the `leaktrace` command refuse a server URL that is neither https nor `http://127.0.0.1`.

**Not tested here:** these steps are written from the design, not from a deployment. Try them on a test host first. The project is a laboratory prototype (TRL 3).

1. Run the server, reachable from this machine only:
   ```bash
   export LEAKTRACE_ADMIN_TOKEN=<long random token>
   leaktrace serve --db leaktrace.db --keys leaktrace-keys --k 2 --public-url https://leaktrace.example.org
   ```
   `--public-url` is the address put into the enrolment codes for devices. Keep `--host` at its default. Do not set `LEAKTRACE_TESTMARK_KEY` outside tests.
2. Put a proxy in front, for example Caddy, which gets and renews the certificate itself (`Caddyfile`):
   ```
   leaktrace.example.org {
       reverse_proxy 127.0.0.1:8750
   }
   ```
   With another proxy: TLS 1.2 or newer, pass the `Authorization` header on, allow 32 MB bodies, and do not log that header.
3. Open only port 443 (and 80 for the certificate check) in the firewall.
4. Check from another machine: `https://leaktrace.example.org/log` answers, port 8750 does not.
5. Witnesses run elsewhere, under other administrators: `leaktrace cosign --server https://leaktrace.example.org --keys wkeys --name w1`. Witnesses on the server's own machine add no protection.
6. Verifiers pin the keys once (`leaktrace trust`) and compare them with the operator by another channel.

**TLS is not post-quantum here unless the proxy negotiates a hybrid key exchange.** Traffic recorded today could be read after a break, including files people open. Check what your proxy version negotiates.

**Keys.** `leaktrace-keys/` holds the signing seeds and the file master key. Encrypt them: set `LEAKTRACE_KEY_PASSPHRASE` and run `leaktrace protect-keys --keys leaktrace-keys` once (scrypt + AES-256-GCM, see TESTING.md §2a). Without a passphrase they are plain files (owner-only on Linux and macOS; on Windows they get the folder's permissions, so keep them in your user profile). Losing the passphrase loses the stored files. Back the folder up offline, separately from the database and the passphrase. Encryption protects a copied folder, not a running server; an HSM or KMS is still open work.
