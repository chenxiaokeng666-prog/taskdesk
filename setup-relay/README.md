# Taskdesk setup relay

A Cloudflare Worker run by the Taskdesk team at `https://linedesk.ai/api/taskdesk-setup/v1`. A new Taskdesk server
set up without SSH (docs/deploy.md, "Without SSH") reports its install's progress here and, at the end, a join code
for its first person. The person's desktop app or the website's `/setup/` page reads it and shows it. The relay cannot
read any of it.

The website's privacy policy says what it keeps (`privacy.html#setup-relay` in the repository taskdeskdev/website,
https://taskdesk.dev/privacy.html#setup-relay). Change both together.

## End to end encrypted

1. The person's device makes a claim token `tdc1_<id>_<key>` (`electron/setupclaim.cjs` `makeToken`, used by the
   desktop app and the website): id = 16 random bytes, key = 32 random bytes, both base64url (22 and 43 characters).
   It goes into the server's user data as `TASKDESK_CLAIM`; the server keeps it root-only in `/etc/taskdesk/claim`.
2. From the key both sides derive, with HKDF-SHA256 (salt `taskdesk-setup/v1`):
   - info `seal`: the AES-256-GCM key;
   - info `write`: 32 bytes, base64url, the bearer secret for PUT and DELETE. The relay keeps only its SHA-256, set
     by the first PUT of an id, so only the token's holders can write or delete.
3. The server (`scripts/server/setup-report.mjs`) seals its state: base64url of nonce (12) + ciphertext + tag (16),
   AAD `taskdesk-setup/v1`. The JSON names the id again and carries a growing `seq`; the reader checks both.
4. The reader GETs the blob and opens it. Vectors: `electron/setupclaim.cases.json` (sealed by the reporter, opened by
   `setupclaim.cjs` in `electron/setupclaim.test.cjs`).

The relay sees the id, the sealed blob and the request's network address (hashed, for the limits). Without the key
nobody, the relay included, can read the steps or the join code, or put their own report in its place.

## API (base `/api/taskdesk-setup/v1`)

| Method and path | Body / header | Answer |
| --- | --- | --- |
| `PUT /s/<id>` | `{seq, sealed}`, `Authorization: Bearer <write>`, JSON, at most 16 KB | `{ok}`; 409 `{seq}` when `seq` does not grow, 403 another write secret, 413 too large |
| `GET /s/<id>` | | `{sealed, at}`; 404 nothing (yet, or any more) |
| `DELETE /s/<id>` | `Authorization: Bearer <write>` | `{ok}` |
| `GET` (the base) | | `{service, paused}` |

Only the newest report of an id is kept. CORS: `GET` and `DELETE` for the pages in `ORIGINS` (`https://taskdesk.dev`);
the desktop app reads without CORS.

## Limits and what it keeps

- Per id: the hash of the write secret, the newest sealed report, its `seq`, when it was made and last written.
  Deleted 48 hours after the first report (hourly cron, and on read), or at once by DELETE (the server deletes it once
  the first device joined).
- Limits: 20 new setups per network address and hour, 300 writes per address and hour, 120 writes per setup and hour
  (D1 counters with the address hashed, deleted within two hours); 120 reads per address and minute (Cloudflare's rate
  limiting binding `READ_LIMIT`, no database write per read; the pages poll every 3 s).
- No request logs, observability off, the code logs no payloads. `PAUSED = "1"` in `wrangler.toml` stops it (503).

## Deploy

Not deployed yet. Once (production, needs the person's OK):

```bash
cd setup-relay
npx wrangler d1 create taskdesk-setup-relay        # put the id it prints into wrangler.toml
npx wrangler d1 migrations apply taskdesk-setup-relay --remote
npx wrangler deploy
```

No secrets. A server uses another relay with `TASKDESK_SETUP_RELAY=https://…` (or `off`); the desktop app reads the
same variable, the website's page takes `?relay=https://…`.

Tests: `node --test setup-relay/relay.test.mjs` (the Worker against an in-memory D1, with the server's reporter writing
and the desktop app's module reading), `scripts/setup-report.test.mjs`, `electron/setupclaim.test.cjs`,
`electron/setupwatch.test.cjs`.
