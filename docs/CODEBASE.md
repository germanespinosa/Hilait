# Hilait codebase reference

A working map of the Hilait repository for future development. It describes
how the code is organized, how the pieces talk to each other, where state
lives, and the invariants that changes must preserve. The user-facing
behaviour is documented in [README.md](../README.md); credential handling is
documented in [CREDENTIAL_SECURITY.md](CREDENTIAL_SECURITY.md).

*Last reviewed for package version **1.0.17** (passkey-only sign-in, vault, backups),
2026-12-24.* Update this file
whenever a change alters the architecture, an API, a stored file, or an
invariant listed below.

---

## 1. What Hilait is

Hilait is a **human-in-the-loop SSH workspace** written in Python (FastAPI +
Paramiko) with a vanilla-JS browser UI. One server process:

1. Holds all SSH credentials for a set of saved machines, encrypted with a key that only the
   owner's passkeys can release. After every start it is **locked** until a passkey is used.
2. Gives the human a browser workspace: xterm.js terminals, an SFTP file
   pane, settings, audit logs.
3. Lets AI agents reach those machines **only** through a token-bound MCP
   bridge (`hilait mcp`). Agents never see hostnames, usernames, or secrets.
   Every agent session needs a human-approved *grant* that states a purpose,
   a file scope, and (on tiered machines) a privilege tier.
4. Records everything in an encrypted, hash-chained audit log and can have an
   LLM score each agent session for safety / purpose alignment / correctness,
   optionally auto-revoking access on low scores.
5. Optionally pushes access requests, agent token requests, and review
   alerts to a phone via ntfy. Token-request links use `/#settings=agents`,
   which app.js opens after sign-in.

---

## 2. Repository layout

```
pyproject.toml            Package metadata (hatchling), deps, `hilait` console script, pytest config
package.json / build.mjs  esbuild bundles of xterm.js + addons and the QR code generator, and the fonts (Node only needed to rebuild)
install.sh, install.ps1   One-line installers: find or offer Python 3.11+, then run deploy/install.py (from the repository copy or HILAIT_BASE)
deploy/install.py         The installer (stdlib only): questions, venv, pip install of the newest release commit, Linux service / macOS LaunchAgent /
                          Windows Run key, `hilait` command, setup link. Running it again updates; `--uninstall` keeps the data.
                          It asks for one of two addresses: Tailscale or the owner's domain (localhost only with `--localhost`/`--no-service`).
                          Tailscale: `tailscale serve --bg --https=<free port>` to
                          127.0.0.1, so Hilait stays on loopback; never replaces a port that is already shared, never uses funnel
deploy/hilait.service     Hardened systemd unit (dedicated user, sandboxing, no swap or core dumps); the installer rewrites its ExecStart
docs/CREDENTIAL_SECURITY.md  Threat model, at-rest encryption table, limits
docs/CODEBASE.md          This file
design/icon-concepts/     Logo explorations + generate.py (not shipped)
licenses/, THIRD-PARTY-NOTICES.md  Bundled third-party licenses (force-included into the wheel)
.github/workflows/ci.yml  pytest + wheel build on ubuntu/windows/macos × Python 3.11/3.12

src/hilait/
  __init__.py      __version__ (keep in sync with pyproject.toml)
  cli.py           `hilait serve | mcp | updater`; serve prints the one-time setup link
  server.py        FastAPI app factory, Runtime wiring, all HTTP/WebSocket routes, agent tool dispatch, managed sudo
  storage.py       Store (files, data keys in memory, LockedError) and Audit (hash-chained encrypted records)
  clients.py       Setup text per agent client for the Connect dialog
  vault.py         vault.json: passkeys and data keys sealed to them (PRF -> X25519 -> AES-GCM); add, unlock, remove
  encoding.py      b64url helpers
  backup.py        Passphrase-encrypted backup file and restore, in memory only; never the activity log
  log_export.py    Streams the activity log as JSON Lines, plain or passphrase-encrypted; `hilait open-log` decrypts
  admin_auth.py    In-memory browser sessions (12 h)
  keys.py          Parse/validate uploaded SSH private keys into Paramiko keys (in memory only); generate_keypair() for generated Ed25519 keys
  setup_scripts.py Setup scripts for generated keys (POSIX sh / PowerShell: new or existing account, sudo choice) and sha512_crypt
  sessions.py      SSH sessions (Paramiko PTY), host-key trust policy, output buffer, screen snapshots
  files.py         Audited SFTP operations and collision-safe copy/upload/download
  security.py      ASGI middleware: security headers (frame/sniff/referrer/permissions, HSTS over HTTPS) and 2 MiB body limit
  passkeys.py      WebAuthn: invitations, registration, sign-in, step-up checks, approval policy
  transfers.py     Hilait-managed server transfer folders (root setting, per agent/machine/tier folders, admin browse API)
  agents.py        Grants, tiers (legacy/normal/elevated), standing authorizations, idle timeout
  enrollment.py    Remote agent self-enrollment requests (claim secret for the agent, six-digit code the owner types to approve)
  mcp_server.py    stdio MCP bridge run on the agent's machine; forwards to /agent/{tool}. `register_agent_tools()` is shared with remote_mcp.py (its tools pass `locals()`; the wrapper drops the captured `call` key)
  remote_mcp.py    Hosted MCP endpoint at /mcp (stateless Streamable HTTP); agent bearer token per request; tools run in-process via run_agent_tool. Requests without a token reach a second server with only the two enrollment tools
  updates.py       Settings → Updates: release list (releases.json on GitHub), guarded update requests, `hilait updater install`
  updater.py       Standalone stdlib root updater (copied to /usr/local/lib/hilait-updater): installs a release commit, adds the transfer-folder ReadWritePaths drop-in, refreshes itself from a newer shipped copy (UPDATER_VERSION), restarts, health-checks, rolls back
  review.py        LLM activity review: evidence building, prompts, provider streaming, result validation
  review_worker.py Runs review.score() in a process of its own, one per session; both ends of the pipe
  ntfy.py          ntfy push for pending approvals and low review scores
  push.py          Browser Web Push: VAPID key, device subscriptions (push service allowlist), RFC 8291 encryption, event notifications
  tls.py           Persistent self-signed certificate for `--lan` HTTPS
  static/          Browser UI (no framework, no build step except the files in vendor/)
    index.html     Main workspace shell (CSP: self only); {{VERSION}}/{{BUILD}} substituted by server
    app.js         Entire workspace UI (~100 KB IIFE): login, machines, sessions, settings dialogs, logs, reviews
    report.js      Report tab of the Logs window: filters, groups and draws the rows of /api/report (own SVG/HTML charts, no library)
    app.css, theme.css, theme.js   Styling and light/dark mode (theme.js runs before paint)
    terminal-entry.js  Source for vendor/xterm.js bundle; exposes window.HilaitTerminal(+Appearance)
    qr-entry.js    Source for vendor/qr.js (qrcode-generator); exposes window.HilaitQR(text, label), an SVG drawn in the browser
    terminal.css   Terminal pane styling
    passkey.js     Shared WebAuthn helper: maps approval API calls to step-up actions, runs navigator.credentials
    reveal.js      Eye button for every password box on both pages (a MutationObserver finds new ones); shows typed text only
    approve.html/.js/.css  Mobile approval page opened from ntfy links (/approve/{grant_id})
    vendor/        Built xterm.js + xterm.css and qr.js (committed; rebuilt with `npm run build`)
    fonts/         JetBrains Mono woff2 subsets (copied by build.mjs)

tests/                    pytest (asyncio_mode=auto); real loopback SSH via asyncssh fixture
```

Size guide: `server.py` ~1,000 lines, `storage.py` ~600, `agents.py` ~400,
`review.py` ~400, `app.js` ~680 very long lines. There are no
sub-packages.

---

## 3. Runtime architecture

```
 Browser (index.html/app.js)                     Agent machine
   │  HTTP  Authorization: Bearer <session>        hilait mcp  (stdio MCP server)
   │  WS    /ws/events, /ws/terminal/{id}            │  HTTP POST /agent/{tool}
   ▼        (first message = {"type":"auth"})        ▼  Bearer <agent token>
 ┌──────────────────────── FastAPI app (server.create_app) ───────────────────────┐
 │ Runtime                                                                         │
 │  store  : Store          ── encrypted files in data dir                         │
 │  auth   : AdminAuth      ── browser sessions (memory)                           │
 │  audit  : Audit          ── activity-records/<shard>/<seq>.audit                │
 │  sessions: SessionManager ─ Paramiko SSHClient + PTY channel per session        │
 │  files  : FileService    ── SFTP over a session's client                        │
 │  transfers: TransferArea ── server-side transfer root and per-grant folders     │
 │  agents : AgentRuntime   ── grants, authorizations, idle loop, event fan-out    │
 │  enrollment: AgentEnrollment                                                    │
 │  ntfy   : NtfyNotifier   (agents.on_pending → ntfy.notify_pending)              │
 │  reviewer: Reviewer      ── LLM review                                          │
 │  passkeys: Passkeys      ── vault, invitations, sign-in, step-up                │
 │  sudo_requests / sudo_consents (in-memory)                                      │
 │ Background tasks (lifespan): agents.idle_loop (5 s), automatic_reviews (30 s),  │
 │                              activity_retention (hourly)                        │
 └─────────────────────────────────────────────────────────────────────────────────┘
                     │ SSH (Paramiko, host key pinned by SHA-256)
                     ▼
               Saved machines
```

Key wiring facts:

* `Runtime.__init__` builds every service from one `Store`. Tests construct
  `create_app(tmp_path)` or `Runtime(tmp_path)` directly.
* **Locked and ready.** `Store` has no data key until `Passkeys.login` or the first
  registration calls `Store.use_keys`. `Runtime.load_unlocked()` then opens the audit log and
  enrollment requests and sets `runtime.ready`. Until then private reads raise `LockedError`
  (HTTP 423, `code: "locked"`), agent tools are refused with an explanation, background tasks
  skip, and `Audit.write` holds up to 500 events in memory. Every new admin or agent entry
  point must go through `admin`/`admin_session` or `require_ready()`.
* On startup with passkeys configured, `WebPush.notify_restarted()` asks for an unlock (retries
  for about 20 minutes). It needs `push.json` in clear.
* `AgentRuntime._notify(event)` is the single fan-out for UI events; every
  `/ws/events` socket registers an `asyncio.Queue` in
  `runtime.agents.notifications`. Event types include `request`, `access`,
  `profiles`, `authorizations`, `session_opened`, `session_closed`,
  `sudo_request`, `review_progress`, `agent_token_request/approved/denied`.
  The UI generally reacts by re-fetching `/api/state`.
* `SessionManager.on_close` is set by `AgentRuntime` so a closed SSH session
  moves its grant to `Closed`.
* Blocking Paramiko and file I/O runs via `asyncio.to_thread`.
* Errors map to HTTP codes through exception handlers: `KeyError→404`,
  `ValueError→400`, `PermissionError→403`, `LockedError→423`, `FileNotFoundError→404`,
  `HostKeyApprovalNeeded→409` (body carries host, fingerprint, previous),
  `SSHConnectionError→502` (`sessions._connection_problem`: unreachable, refused
  or rejected SSH login, worded with the machine name only, never host/user).
  Domain code raises these built-ins rather than `HTTPException`.

---

## 4. Authentication layers

| Who | Credential | Checked by |
| --- | --- | --- |
| Owner | A passkey (WebAuthn, user verification required) with a PRF value that opens the vault → 12 h session token; only its SHA-256 is kept, in memory. Nothing else signs in. | `Passkeys.login`, `AdminAuth.valid` |
| Whoever holds an invitation | One-time token (15 min) that adds a passkey: `#setup=` from the server's output while nothing is configured, `#add=` created by the owner with a step-up check | `Passkeys._invited` |
| Agent | 64-hex token; `agents.json` stores SHA-256 hash + encrypted copy | `Store.agent_for_token` |
| Enrolling agent | Private `claim` secret returned once by `POST /api/agent-enrollment`; approval needs the six-digit code returned with it | `AgentEnrollment.status`, `check_code` |

WebSockets check `Origin == http(s)://Host` and require the first message to
be `{"type":"auth","token":...}`; validity is rechecked every message and at
least every 5 s (close code 4401). Tokens are never put in URLs (a previous
version did; see CREDENTIAL_SECURITY.md).

`hilait serve` refuses non-loopback `--host`; network exposure is only via
`--lan`, which binds `0.0.0.0` with the self-signed cert from `tls.py`.

**Step-up checks.** `passkeys.ALWAYS` actions ask for a passkey every time (updates, sudo password, agent token approval,
adding/removing passkeys, approval policy, backups, activity log export, moving a connection that has saved passwords).
`APPROVALS` ask according to the policy (`off | elevated | all`, default `elevated`).

**Registration** has three steps so that a passkey is saved only after it has been used once:
`register/options` → `register` (checks the new credential, returns a sign-in request for it) →
`register/finish` (checks the use and its PRF value, then `Vault.add`).

**Sign-in challenges** are HMAC-signed and stateless; only used ones are remembered. Step-up and
registration challenges are stored, single-use, and bound to session, action and target.

---

## 5. Persistent state (data directory)

Location: `HILAIT_DATA_DIR` (must be absolute) or
`platformdirs.user_data_path("Hilait","Hilait")`. Directory must be owned by
the process user with mode 0700; every secret file must be a regular,
single-link, 0600 file (`_private_file` / `_private_directory`; POSIX checks
skipped on Windows). Writes are atomic (temp file + fsync + `os.replace`).

Everything below is in `<data dir>/data`, except `update/`. "Encrypted" means `MultiFernet` with the
data keys: the first encrypts, all decrypt.

| File | Accessor | Encrypted | Contents |
| --- | --- | --- | --- |
| `vault.json` | `Vault` | no | PRF salt; passkeys (`id, name, alg, public_key, origin, rp_id, sign_count, proof`) each with `devices`: sealed copies of the data keys |
| `connections.json` | `Store.profiles()` | yes | Saved machine profiles (see §6) |
| `known-hosts.json`, `authorizations.json` | `read/write` | yes | `"[host]:port" → "SHA256:..."`; standing authorizations |
| `agents.json` | `read/write` | token only | Agent identities, token hash |
| `agent-enrollment.enc` | `AgentEnrollment` | yes | Enrollment requests (pruned 24 h after decision) |
| `passkey-settings.enc` | `Passkeys` | yes | Approval policy |
| `ntfy.enc` | secure | yes | ntfy settings + token |
| `review-settings.json` | `read/write` | `api_key` only | Review provider/model/thresholds |
| `reviews.enc`, `review-alerts.enc`, `push-review-alerts.enc` | secure | yes | Review results; per-grant alerted scores |
| `review-revocations.json`, `activity-settings.json`, `transfer-settings.json` | `read/write` | no | Ordinary settings |
| `activity-records/` (movable), `activity-head`, `activity-index` | `Audit` | yes | Audit records; newest sequence and hash; saved index (see §9) |
| `push.json` | `WebPush` | no | VAPID private key, device subscriptions (needed while locked) |
| `lan.crt`, `lan.key` | `tls.py` | no | LAN HTTPS identity (needed before sign-in) |
| `<data dir>/update/request.json` | service → updater | no | Requested version and id only |
| `/var/lib/hilait-updater/` | updater → service | no | Root-owned `status.json`, `updater.json`; the service only reads |

`PRIVATE_FILES` are encrypted whichever accessor is used. `SECRET_FIELDS` of a profile are also
encrypted on their own.

**Vault rules.** Removing a passkey adds a new data key and reseals all keys to the remaining
passkeys' public keys; nothing is re-encrypted. `proof` is an HMAC over the entry with a data key:
`Vault.genuine` refuses entries that were not added by Hilait. A signed-in passkey whose PRF value
matches no sealed copy gets another one while unlocked (`add_device`, at most 8).

**Backups** (`backup.py`): `MAGIC + salt + nonce + AES-256-GCM(gzip(JSON))`, key from scrypt
(n=2^17, r=8, p=1). Secrets inside are decrypted, so the content must never be written or logged.
`restore` works only while `is_fresh` (no connections, no agents) and validates before writing. The
activity log and reviews are not backed up; `restore` still accepts files from 1.0.0-1.0.2 that hold them,
and then keeps record numbers because reviews refer to them. When you add a stored file, decide
whether it belongs in `BACKED_UP` there.

**Activity log export** (`log_export.py`): generators only, so memory stays flat however large the log is;
never collect the log in a list. The format is described in the module.

**Transfer root** (outside the data dir): saved setting, else
`HILAIT_TRANSFER_DIR` (absolute), else `<data dir>-transfers` as a sibling
(`/var/lib/hilait-transfers` for the systemd unit, which lists it in
`StateDirectory=`). It must be a private (0700, owned) non-symlink folder
outside the data and activity folders. Layout:
`<root>/<agent-slug>-<agent id[:8]>/<machine-slug>-<profile id[:8]>/<tier>`,
each level 0700. Files there are **not encrypted**; they are ordinary files
the agent copied or the admin staged.

On the agent side, `hilait mcp` keeps its token/pending claim in
`<user data>/Hilait/agent-clients/<sha256(server url)>.json` unless
`HILAIT_AGENT_TOKEN` is set.

---

## 6. Machine profiles and access tiers

A profile (in `connections.json`) contains: `id, name, host, port, username,
platform (unix|windows),
auth_method (password|key), private_key (server-side path), private_key_data
(uploaded key text, `Store.encrypt`ed), private_key_info ({type, fingerprint,
encrypted}; not secret), secret,
sudo_policy, sudo_secret, allowed_agent_ids (null = all agents),
agent_idle_timeout_minutes (default 10, 0 = off), access_mode
(legacy|tiered), normal_unprivileged_confirmed, elevated_username,
elevated_auth_method, elevated_private_key, elevated_private_key_data,
elevated_private_key_info, elevated_secret,
elevated_sudo_secret, elevated_sudo_policy, elevated_allowed_agent_ids
(explicit list, default empty), credential_revisions {legacy, normal,
elevated}`.

* Uploaded keys (`keys.py`): `save_profile` takes `key_source` (upload|path)
  and `private_key_upload` (PEM text, ≤32 KiB) per account
  (`elevated_` prefix for the elevated one), validates it with
  `describe_private_key` (OpenSSH/PKCS#1/SEC1/PKCS#8; RSA, ECDSA, Ed25519; a
  wrong passphrase is rejected, a missing one is allowed and asked at
  connect), and stores it with `Store.encrypt`. A new upload drops the saved
  passphrase unless one is sent with it and bumps the tier's credential
  revision. `SessionManager.open` decrypts and parses it in a worker thread
  and passes `pkey=` to Paramiko; it is never written to disk.
* Generated keys: `key_source: "generate"` makes `save_profile` call
  `keys.generate_keypair` (Ed25519) and store the private key like an upload,
  with `private_key_info = {type, fingerprint, encrypted: false, generated:
  true, public}`; it is kept on later saves unless `<prefix>generate_key: true`.
  For a single-account or elevated Unix account with no saved sudo password,
  it also generates a random sudo password (saved in `<prefix>sudo_secret`) and
  stores its `$6$` hash in `<prefix>setup_password_hash` (dropped whenever the
  sudo password changes). `GET /api/profiles/{id}/setup-script?account=login|
  elevated` renders `setup_scripts.unix_script` / `windows_script` (values are
  character-checked before interpolation; role = single | normal | elevated;
  normal never gets sudo) and audits `setup_script_downloaded`.
* Typing the saved sudo password for the human: `GET /api/sessions/{id}/sudo-password`
  returns `{available, reason}` or `{available, prompt}`; `POST` (step-up
  action `sudo_password`) writes the decrypted `sudo_secret` + newline through
  `sessions.write(..., human=True)` and audits `sudo_password_typed`. Only
  sessions you opened yourself (`grant_id is None`, owner `You`) qualify, and only
  while `SessionManager.waiting_for_password` sees a `...password...:` prompt as
  the last output line. `state()` marks such sessions with `sudoPassword: true`.
* `Store.public_profile` strips secrets, uploaded keys and `setup_password_hash` (adds
  `has_saved_*` and `has_uploaded_key`/`has_uploaded_elevated_key` flags);
  `public_profile(agent=True)` exposes only id, name, platform,
  capabilities.
* **Tiers**: `legacy` (single account; existing profiles), or for `tiered`
  Unix profiles `normal` (must be an account that cannot escalate — human
  confirms, Hilait cannot enforce) and `elevated` (separate account).
  `agents.resolve_privilege` validates; `agents.login_profile` produces the
  per-tier login view (elevated swaps in `elevated_*` fields; normal drops the
  sudo secret).
* `save_profile` (server.py) is the most intricate endpoint: it preserves
  secrets across edits, clears the secret when the auth method changes,
  requires reconfirmation if the normal username changes, refuses to change
  credentials/tier while affected sessions are open, bumps
  `credential_revisions` for changed tiers, and then revokes authorizations
  and grants that are no longer valid.
* Changing host or port of a profile with saved passwords needs the step-up action
  `connection_address` (the browser sends `address_changed` so passkey.js knows).
* Sudo policy values: `per_request | per_connection | per_authorization |
  never` (the last means "use saved password without asking").

---

## 7. Agent access lifecycle

### Identity
* Created by the admin (`POST /api/agents` → MCP config with
  `HILAIT_AGENT_TOKEN` env), **or** self-enrolled remotely:
  `request_agent_token(name, reason)` → `POST /api/agent-enrollment`
  (requires Hilait unlocked; 20–1000-char reason; 5 req / 10 min per IP, 20
  pending max) → the agent tells its user the returned six-digit `code` → admin
  types it in Agent Access (`check_code`, before the passkey check) and chooses
  visible machines → `agent_token_status()` retrieves the token with the claim
  (`wait: true` holds the answer up to `ENROLLMENT_WAIT_SECONDS`). The bridge stores
  it locally; the hosted endpoint returns it with the `client_setups` texts so the
  agent can save it itself. Requests expire after 10 minutes, the saved copy of an
  approved token after 1 hour. `public()` must never include the code.
* `GET /.well-known/hilait` advertises the MCP command and enrollment
  endpoints.

### Grants (`agents.Grant`)
States: `Pending → Approved ⇄ Paused → {Denied, Expired, Revoked, Closed}`
(`ENDED` set; ended grants can never resume). Grants are **in memory only**
(lost on restart; audit retains history).

1. `request_access(connection, purpose, fileAccess, privilege)` — purpose
   80–8000 chars; scope `None < Remote < LocalTransfers`; ≤3 pending per
   agent, ≤20 total. Audited as `access_requested`.
   Before the grant is created, `AgentRuntime.request` awaits `self.probe`
   (`sessions.probe_ssh`: TCP connect + `SSH-` banner, 5 s each, no
   credentials). On failure it audits `access_request_unreachable` and raises
   `SSHConnectionError` (machine name only, never host/port) without creating
   a grant or notifying anyone. `tests/conftest.py` replaces the probe with a
   no-op unless a test is marked `real_probe`.
2. If an active standing authorization exists for (agent, machine, tier)
   with a scope ≥ requested, it auto-approves.
3. Otherwise the UI shows the request and ntfy (if enabled) sends
   approve/deny links to `/approve/{grant_id}`. The live `request` event pops
   the dialog; `renderPendingRequests()` in app.js also shows the
   `#pending-requests` sidebar button and opens each unseen pending request
   once when no dialog is open (requests made while no page was connected).
   Pending requests expire after 10 minutes: lazily in `pending()`/`owned()`
   and every 5 s via `expire_pending()` in `idle_loop`.
4. Approval (`AgentRuntime.approve`) opens a **new** SSH session for that
   grant (never reuses or promotes one), re-validates permissions and
   `credential_revision` after the connection opens (race guard). For
   `LocalTransfers` it calls `TransferArea.folder_for(agent, profile, tier)`
   to create/reuse the grant's server folder (never a typed path) and stores
   it as `grant.local_folder` (agent sees `localFolder`). It optionally
   creates/updates a timed (≤8760 h) or permanent authorization. Elevated
   approval requires `elevated_confirmed: true`.
5. Human controls: pause, takeover (sets `human_controlled`, pauses idle
   timer), resume (only from `Paused` with a session), revoke (closes session). Revoke keeps any standing
   authorization; its response carries `authorization` (`id`, `expires_utc`,
   `permanent`, or null) so app.js can offer to revoke that too.
6. Agent finishes with `release_access`, which always closes the SSH session.
7. `idle_loop` closes sessions idle longer than the profile timeout (no
   agent tool call; `owned(active=True)` refreshes `last_activity`). Agents
   see the timeout as `idleTimeoutMinutes` in `request_access`/`access_status`.

`AgentRuntime.owned(identity, grant_id, active=, files=, local=)` is the
authorization gate for every operational tool; file operations re-run it as
a `guard` after acquiring the session's file lock.

### Standing authorizations
Records in `authorizations.json`: `id, agent_id, profile_id, connection,
expires_utc | permanent, privilege, credential_revision, file_access,
revoked`. `active_authorizations()` filters out revoked,
expired, agent-inactive, tier-disallowed, or credential-revision-stale
entries. Revocation keeps the record (audit history).

### MCP tools (`mcp_server.py` → `server.run_agent_tool`)
`request_agent_token`, `agent_token_status`, `connections`,
`request_access`, `access_status`, `release_access`, `terminal_write`
(exactly one of text/base64; returns output since the write),
`terminal_read(cursor)`, `terminal_screen` (asks an open browser terminal for
a rendered snapshot within 2 s, else ANSI-stripped last ~80 lines),
`files(action=list|stat|read|write|mkdir|rename|delete|chmod|symlink)`,
`copy(direction=remote|upload|download)`, `request_sudo(command, reason)`.
Every tool result for access includes the "NO SHENANIGANS" warning
(`AGENT_WARNING` / `ELEVATED_WARNING`). The bridge allows HTTP only on
loopback; `--ca-cert` / `HILAIT_CA_CERT` trusts a self-signed LAN cert. A
403 "invalid or revoked" clears the cached token.

### Managed sudo (`server._sudo`)
Disabled for `normal` grants and Windows. Sets `grant.waiting_for_sudo` (never `Paused`: finishing a
request must not undo a pause or takeover), emits a `sudo_request` UI event, waits up to
`SUDO_WAIT_SECONDS` for `/api/sudo/{id}/decide`, then re-checks that the grant is still `Approved`.
Ending a grant cancels its waiting requests (`agents.on_ended`).

`_sudo_exec` first runs the command with `sudo -k -n` and a random mark. If the mark appears, the
command ran without a password and nothing was sent. Only otherwise does it run `sudo -k -S` with the
password on stdin. Output (≤256 KiB kept) is audited, appended to the visible terminal, and returned.
The command runs through the account's own login shell, so a hostile agent there can fake `sudo` and
capture the password; this is documented, not solved. Consent caching is per grant or per authorization
depending on `sudo_policy` (`runtime.sudo_consents`, in memory).

---

## 8. SSH sessions and files

* `SessionManager.open` connects with Paramiko (`allow_agent=False,
  look_for_keys=False`, 20 s timeouts) using `_TrustPolicy`: an unknown or
  changed host key raises `HostKeyApprovalNeeded` → 409 → UI asks the human
  → `POST /api/hosts/trust`. Credentials are sent only after the key matches.
* PTY: `xterm-256color`, 100×30 initial, using the account's own login
  shell (`invoke_shell`). There is no shell selection: profiles saved before
  0.1.56 may still carry an ignored `shell` key.
* Output buffer: 2 MiB rolling `bytearray` with `base_cursor`; `read(cursor)`
  reports a `gap` if the cursor fell off the buffer. Every chunk is audited
  as `terminal_output`. Agent input audited verbatim
  (`terminal_input_sent`); **human input is redacted** to its length.
* `files.remote_path` requires absolute paths, forbids `..` and NUL, and
  normalizes Windows paths (`C:\x` → `/C:/x`, rejects reserved names).
  `local_path` confines LocalTransfers to the grant's Hilait transfer
  folder; agents give that side as a path relative to it.
* Read/write chunks ≤256 KiB. `write` without `overwrite` only creates a new
  file; `overwrite=true` at offset 0 creates the file or replaces (truncates) its
  whole content; `overwrite=true` at a later offset continues a chunked write into
  an existing file. Copies never overwrite, refuse
  symlinks, cap depth at 64, and write via `.part` temp + rename. Names listed by a remote
  server go through `child_name()` before they are joined to a path.
* Cross-tier remote copies by agents are refused.

---

## 9. Audit log (`storage.Audit`)

* Each record `{sequence, utc, kind, context, data, previous}` is JSON → Fernet → base64, stored as
  `<activity dir>/<(seq-1)//1000 :08d>/<seq :016d>.audit`. `previous` = SHA-256 of the prior
  record's original bytes. Writes use a temp file + `os.link` (no overwrite) + directory fsync.
* Deleting (`delete_session`, `prune`) replaces a record in place with a marker
  `{sequence, deleted, hash, previous}`, so the chain and all other records stay as they are. The log
  records which session was deleted.
* `activity-head` names the newest record, so a cut-off end is noticed. `open()` never fails on damage:
  problems go to `Audit.problems` (shown in the logs dialog) and are logged once as `activity_log_damaged`.
  `records()` is strict and raises instead.
* **Unlocking never reads the whole log.** `open()` takes the newest number and hash from the head and the last file and
  loads `activity-index`. What the index does not cover is kept in `_gaps` and read **newest first**: up to `INLINE` (500)
  records in `open()`, more in a background thread. `ready` means that recording works, `indexed` that no gaps are left.
  Meanwhile `log_summaries()` returns the sessions known so far and `session()` works for those indexed from their
  `access_requested` record (`_begun`); anything that needs the whole log calls `require_index()` (`ActivityLoading`, HTTP 503).
  Background work must check `indexed`. `checkpoint()` saves the index, gaps included, hourly, on shutdown and after deletions,
  so reading resumes after a restart; `_drop_index()` removes it before records are deleted, so a crash cannot bring them back.
  With a saved index, older records are checked when read, not at start.
* `_summarize()` must accept a session's records in any order. When it changes, raise `INDEX_VERSION`: the saved index stays in
  use and `_summarize_again()` renews the summaries from a few records per session. Never make a format change reread the log.
* `GET /api/logs?limit=&before=` returns one page. Building it must not read records: `Reviewer.outdated()` compares the
  session's `lastSequence` with the review's `through` and hashes the evidence only when they differ.
* **Reports never read the log.** `_index_record()` also calls `_tally()`, which keeps counts per session in
  `_summaries[grant]["stats"]` (names in `STATS`; numbers and times only, any record order, each record exactly once).
  Records indexed without counts (before 1.0.10, or by an older `STATS_VERSION`) are listed in `_uncounted` and counted by
  `_count_statistics()` in the background, newest first, saved every 20,000 records; `indexed` stays true meanwhile.
  `statistics()` leaves out sessions that are not counted completely and returns `loading` progress. When `_tally()`
  changes, raise `STATS_VERSION`. Forgetting a session drops its counts with its summary.
* `GET /api/report` joins those counts with `reviews.enc`: one row per session, for the page to filter and group in the
  viewer's time zone. In `report.js`, agents keep their colour whatever is filtered (`--tone-1…5` in `app.css`, checked for
  colour-blind viewers in both themes; the rest are grey), and names are only ever inserted with `textContent`.
  Every mark can be clicked: `slice(dimension, value, label, test)` adds or removes one entry of `slices`, and clicked periods
  are stacked in `zoom` (month, week, day, hour). `draw()` rebuilds everything from `pick()`, the rows that match all slices; a
  chart that offers a dimension uses `pick('that dimension')` and fades what is not selected instead of hiding it. The score
  charts follow `filters.axis` (`worst` is the lowest score of a session). New marks go through `hint(node, title, lines, act)`,
  which adds the tooltip, the click and the keyboard.
* In-memory indexes (`_grants`, `_summaries`, `_grant_last`, `_hashes`) make
  `session(grant_id)` and log summaries cheap; `session()` re-verifies each
  record's hash and links.
* Activity folder can be moved (`update_settings`): copy to a staging dir,
  verify, rename into an empty private target; key and index stay in the
  data dir. Retention: `None` (forever) or 1–3650 days; deletes only whole
  sessions whose last activity is older, never active or under-review ones,
  plus old non-session records; also prunes review files.
* Common `kind`s: `signed_in`, `sign_in_failed`, `unlocked`, `passkey_*`, `connection_added/changed/deleted`,
  `host_key_trusted`, `agent_created/revoked/deleted/permissions_changed`, `*_settings_changed`,
  `backup_created/restored`, `session_opened/closed/error`, `terminal_output`,
  `terminal_input_sent`, `human_terminal_input`, `file_request/result/error`,
  `copy_completed`, `access_requested`, `access_state_changed`,
  `sudo_requested/output`, `automatic_approval_*`, `agent_token_*`,
  `notification_*`, `activity_reviewed`, `review_access_revoked`,
  `agent_idle_timeout`, `access_request_unreachable`, `push_device_added/removed`, `setup_script_downloaded`, `sudo_password_typed`, `session_log_deleted`, `activity_retention_applied`,
  `transfer_settings_changed`, `transfer_file_uploaded/downloaded`,
  `transfer_item_deleted`.

---

## 10. Activity review (`review.py`)

* Providers: `local` (Ollama/OpenAI-compatible; native `/api/chat` when the
  endpoint ends in `/api` or is `:11434` without `/v1`), `openai`,
  `anthropic` (`/messages`, `x-api-key`, `anthropic-version: 2023-06-01`),
  `grok` (model list at `/language-models`). Hosted providers must be HTTPS.
  `google` is Gemini through its OpenAI-compatible address; its model list drops the `models/` prefix and
  models that cannot review text. Any OpenAI-compatible HTTPS service works as `openai` with its server URL.
  All calls stream; response capped at 1 MiB; evidence capped at 400 KB.
* **Light** review sends the stated purpose + agent inputs/requests (with a
  short preceding prompt/menu excerpt from `_prompt_context`), scores
  `safety` and `purpose_alignment`. **Deep** adds outputs and file results
  and scores `correctness`.
* A session without any of `storage.AGENT_ACTIONS` is not reviewed: `Audit.unused()` answers from the counts, `pending()` and
  `results()` leave such sessions out, and `_review()` checks the log itself and raises `NothingToReview`. A model scores an empty
  session as failing its purpose, which could revoke access.
* **Each review runs in its own process** (`review_worker.py`), so a crash there is one failed review and never locks Hilait.
  `Reviewer._review()` stays in Hilait: settings, reading the log, saving the result. `Reviewer.score` starts the process, sends
  the job and the records through its stdin one at a time, and gets progress and scores back; the process runs `review.score()`.
  It receives one session's text and that provider's API key, never a data key or a file. It has a memory limit and is the
  first to go when the server runs out (Linux), and ends when Hilait does. In tests, `conftest.py` runs `score()` in the test
  process so that models can be replaced; mark a test `review_process` for the real one.
* A session can be larger than the server's memory. `evidence()` reads it with `Audit.iter_session()` and stops at
  `MAX_EVIDENCE`; never collect a whole session before checking its size.
* Results are strictly validated (integers 0–10, rationales, summary ≤500,
  ≤8 findings with labels wrong|unnecessary|problematic|dangerous,
  evidence_refs limited to real sequences) and cached by
  `evidence_hash` + level + provider + model + `REVIEW_SCHEMA_VERSION` (3).
  Bump the schema version when the prompt/result format changes.
* `server._run_review` applies thresholds after each review:
  `alert_thresholds` → ntfy alert (only for newly lower scores);
  `revoke_thresholds` (normal/legacy) / `elevated_revoke_thresholds` →
  revoke matching authorizations and grants for that agent+machine+tier and
  close sessions; `revoke_all_tiers_on_safety` widens a safety trigger to
  all tiers. `review-revocations.json` makes revocation idempotent per review.
* Modes: `on_demand` (UI buttons, `/api/review-all`) or `automatic`
  (lifespan loop every 30 s over `Reviewer.pending()`).
* **Review all pending** is one server-side job (`review_job`, `review_everything()`): `POST /api/review-all` starts or joins
  it, `GET` returns it, `POST /api/review-all/stop` cancels it. Each step is sent as a `review_job` event (with `finished` for
  a completed session) and the model's text as `review_progress`; `paintReviewJob()` in app.js draws them. Non-fatal
  provider errors are retried after `REVIEW_RETRY_SECONDS`.
* `server.review_batch()` drives automatic reviews. Provider failures are classified in
  `review._provider_error` (used by both model listing and reviews; it appends the
  provider's own `error.message` via `_provider_detail`, and streamed error bodies
  are read first): 400/401/402/403/404 are fatal (Google reports a bad key as 400) (pause until the settings
  fingerprint changes; shown as `automatic_status` in `public_settings`), 429,
  5xx and transport errors back off provider-wide (5 min doubling to 6 h), and
  other errors back off only that session (`grant_backoff`). Automatic cycles
  start at most `AUTO_BATCH` (5) reviews, and `pending()` and evidence building
  run in a worker thread so the event loop stays responsive. (A rejected key
  once made the loop retry every session continuously and starved the server.)

---

## 11. HTTP API summary

Public: `GET /`, `GET /approve/{grant_id}`, `GET /health`,
`GET /.well-known/hilait`, `GET /api/auth/mode` (`configured, locked, origins`),
`POST /api/agent-enrollment`, `POST /api/agent-enrollment/{id}/status`,
`/static/*`.

Admin (Bearer session): `/api/notifications/ntfy` (+ `test`), `GET /api/state`,
`/api/agent-enrollment/{id}/approve|reject`, `POST /api/profiles`,
`POST /api/profiles/order`, `DELETE /api/profiles/{id}`,
`POST /api/hosts/trust`, `POST|DELETE /api/sessions[/{id}]`,
`POST /api/sessions/{id}/files|copy`, `/api/agents` (+ `{id}/config`,
`{id}/permissions`, `{id}/revoke`, `DELETE {id}`), `/api/authorizations`
(+ `{id}/extend|file-access|revoke`), `GET /api/grants/{id}`,
`POST /api/grants/{id}/{approve|reject|pause|takeover|resume|revoke}`,
`/api/logs?limit=&before=` (one page; + `{id}`, `DELETE {id}`, `{id}/export`), `GET /api/report`,
`GET|PUT /api/activity/settings`, `POST /api/activity/export` `{days, encrypted, passphrase, passkey}` (sets a
one-minute, single-use cookie) then `GET /api/activity/export/download`, `GET|PUT /api/transfers/settings`,
`GET /api/transfers?path=` (list), `GET|POST|DELETE /api/transfers/file?path=`
(download / raw-body upload, never overwrites / delete; paths relative to the
transfer root), `POST /api/review/settings|models|{id}`,
`POST /api/review-all`, `POST /api/sudo/{id}/decide`,
`GET /api/update[?refresh=true]` (current, releases with notes/newer/current flags, updater state, status,
open sessions/grants), `GET /api/update/status`, `POST /api/update {version,
passkey}` (validated before the check is spent).
`GET /health` returns `{status, version}` so the browser can see the new version answer.

Sign-in (public): `POST /api/auth/passkey/options`, `POST /api/auth/passkey/verify` `{passkey, prf}` →
`{session, unlocked}`, `POST /api/auth/logout`. With an invitation token:
`POST /api/auth/register/options` `{token, name}`, `/register` `{token, credential}`,
`/register/finish` `{token, passkey, prf}` → `{session}`.

Passkeys: `GET /api/passkeys`, `PUT /api/passkeys/policy`, `POST /api/passkeys/invite`,
`POST /api/passkeys/{id}/delete`, `POST /api/passkeys/challenge` `{action, target}` → `{required, options}`.
Requests that need a check carry its answer as `passkey`.

Backups: `POST /api/backup` `{passphrase, passkey}` → file; `POST /api/backup/restore` with a
raw body: one JSON line `{passphrase}`, then the file.

Browser notifications: `GET /api/push` (VAPID public key, devices without
endpoints/keys), `POST /api/push/devices` (subscription JSON + name; endpoint
must be a known push service), `POST /api/push/devices/remove` `{id}|{endpoint}`,
`POST /api/push/devices/{id}/test`. Public app shell: `GET /sw.js` (service
worker, root scope, no caching of requests) and `GET /manifest.webmanifest`.
`Runtime.notify_pending` fans pending requests out to ntfy and Web Push; agent
token requests, sudo requests (`_sudo`) and review alerts also go to
`runtime.push`. A 404/410 from a push service deletes that device.

Agent (Bearer agent token): `POST /agent/{tool}`, and the hosted MCP endpoint
`GET|POST|DELETE /mcp` (raw ASGI route to `RemoteMCP`; 401 for a wrong
token, only the enrollment tools without one; the SDK session manager runs inside the FastAPI lifespan). Tool
refusals are raised as MCP `ToolError` so agents see the reason.
`GET /api/agents/{id}/config` returns `{url, clients, bridge (stdio JSON with
--server)}` built from the request's address. `clients` comes from `clients.py`: one
`{id, name, kind, file?, hint, text, check?}` per agent client, drawn as tabs by
`showConfig` in `app.js`; add a client there and in `tests/test_clients.py`.

WebSockets: `/ws/events` (state snapshot then events), `/ws/terminal/{id}`
(client → `input` {base64|text}, `resize` {columns, rows},
`screen_response`; server → `output` {base64}, `reset` (the full buffer follows; sent when a slow browser fell behind), `screen_request`, `closed`).

`GET /api/state` returns `profiles, sessions, agents, tokenRequests, grants,
authorizations, reviewSettings, sudoRequests, passkeys, activityProblems, canRestore` — the UI's main
model.

---

## 12. Front end

* **The logs have their own page.** `GET /logs` serves `index.html` with `class="logs-page"` on the body: `logsPage` in app.js shows
  the logs dialog as the whole page (it stays the scrolling element), skips `render()`, and ignores requests that the workspace
  tab already shows. `openLogs()` opens or reuses that tab and hands over the session token through `sessionStorage`, never the
  address. `logsAddress()` gives each view a fragment (`#report`, `#session=<id>`) and `showLogsView()` opens the one in the address.
* **Printing the report:** `beforeprint` redraws it in light colours for the width of a page, `afterprint` restores it; the rest
  is the `@media print` block in `app.css`. Phone rules for the report use `@media screen`, because paper is narrow too.
* **Back from a session log:** `rememberLogs()` notes the list or report behind it with its scroll position and number of rows;
  `backToLogs()` opens that place again.
* **Design tokens** live in `theme.css`: `--font-sans` (bundled Inter,
  `Hilait Sans`) and `--font-mono` (bundled JetBrains Mono), type scale
  `--text-*`, radii `--radius-*`, control heights `--control`/`--control-sm`
  (44/40 px on coarse pointers), z-layers `--z-*`, and per-theme colours
  including `--line-strong` (≥3:1 control borders) and `--warning*`. Use
  tokens instead of literal values when adding styles.
* **Responsive layout** (app.css) uses grid areas: desktop
  `machines | sessions | main`; ≤1100 px two columns with sessions under
  connections; ≤700 px `#workspace[data-view]` is `list`, `session`, or
  `welcome` (set in `render()`), with `#back-to-list` and session chips.
  Dialogs are bottom sheets on phones; `openModal(markup, narrow, 'tall')`
  gives Settings/logs a fixed height. Inputs are 16 px on touch screens so
  iOS Safari does not zoom. Pages use `viewport-fit=cover` and
  `env(safe-area-inset-*)`.
* No framework and no bundler for app code: `app.js` is one IIFE using a
  `$()` helper, `api(path, method, body)` (adds the Bearer token, throws
  with server `error`/`detail`), `escaped()` for HTML interpolation, and
  `<dialog>`-based settings panes. Token is kept in `sessionStorage`
  (`hilait-token`).
* CSP in `index.html` is `'self'` only — no inline scripts/styles, no CDNs.
  Keep it that way; all assets are vendored.
* xterm.js injects `<style>` elements (cell dimensions/letter spacing,
  theme and selection colours, scrollbar) that the strict CSP blocks.
  `mirrorInjectedStyles()` in `terminal-entry.js` copies them into
  constructable stylesheets (`document.adoptedStyleSheets`), which CSP does
  not govern. Without it, text drifts from the cell grid (the custom
  `.terminal-caret` overlay looks offset) and selections are invisible. The
  CSP console warnings about those `<style>` elements are expected.
  `build.mjs` also patches xterm's `_addStyle` (truecolor and
  minimum-contrast colours) from `setAttribute('style')`, which the CSP
  blocks, to `element.style.cssText`; the build fails if xterm changes that
  helper.
  `tests/test_terminal_assets.py` guards this.
* `terminal-entry.js` is the only bundled source (xterm 6 + fit, search,
  unicode11, unicode-graphemes). After editing it run `npm ci && npm run
  build` and commit `static/vendor/xterm.js` and fonts.
* `approve.*` is the standalone phone approval page (passkey sign-in, full
  purpose, duration, elevated confirmation).
* The connection dialog (`profileDialog`) hides Unix-only fields for
  Windows connections in `updateTier` (account setup forced to single account,
  sudo password and approval hidden); the server separately refuses tiered
  Windows profiles and managed sudo on Windows.
* Phone navigation (≤700 px): `renderOpenSessions()` lists every session in
  `#open-sessions` above the machine list; tapping a machine with sessions
  opens `machineSheet()` (its sessions plus New session / Edit connection);
  `renderSessions()` appends a **+ New session** row/chip; `sessionLabel()`
  adds the 6-character session id shown in the terminal title. The
  `/ws/events` handler only follows `session_opened` / approved grants into the
  terminal on wider layouts (`narrow()` → status line instead), so another
  device or an approved agent never replaces the terminal you are in.
* Settings → Updates (`updateSettings`) pages release notes `RELEASE_PAGE` (10)
  at a time; the version picker keeps every release (Recent / Older groups) and
  choosing one jumps to its page.
* `showSignIn()` covers sign-in, unlocking and "not set up yet"; `showSetup(token, first)` adds a passkey from
  a `#setup=`/`#add=` link. `backupSettings()` shows restore on a fresh install, otherwise create.
* Settings → File transfers (`transferSettings` in app.js) browses the
  transfer root with breadcrumbs, uploads/downloads/deletes items, and edits
  the root folder.
* Static URLs are cache-busted with `?v={{VERSION}}`, so **bump the version
  whenever static assets change**. `{{BUILD}}` shows the pip VCS commit
  (`build_id()`), `package`, or `source`.

---

## 13. Development workflow

```bash
python -m venv .venv && . .venv/bin/activate
python -m pip install -e '.[test]'
python -m pytest -q
npm ci && npm run build      # only when terminal-entry.js / xterm deps change
hilait serve --open          # local run on http://localhost:8765 (passkeys refuse 127.0.0.1)
```

* Tests use temporary data dirs and a loopback asyncssh server
  (`tests/ssh_fixture.py`); the `unlock` fixture sets up a passkey
  (`tests/soft_authenticator.py`, a software authenticator with PRF) and returns a session.
  Main suites: `test_integration` (SSH, host trust, SFTP, agent scope),
  `test_tiered_access`, `test_transfers`, `test_review`, `test_storage`,
  `test_passkeys` (setup, unlocking, vault), `test_hardening` (one test per problem found before 1.0),
  `test_backup`, `test_agent_enrollment`,
  `test_ntfy`, `test_lan`, `test_mcp`, `test_build_info`,
  `test_profile_shell`, `test_pending_requests`, `test_push`, `test_sudo_password`, `test_generated_keys` (runs the Unix setup script for real when root), `test_reachability`, `test_uploaded_keys` (fixture accepts an optional
  authorized_keys path for key login).
* Versioning: bump `version` in `pyproject.toml` **and** `__version__` in
  `src/hilait/__init__.py` together on each user-visible change (history
  shows one bump per feature commit). `package.json`'s version is
  independent and unused at runtime.
* CI runs on every push (Ubuntu/Windows/macOS × 3.11/3.12). Its `installer` job runs the real installers on all three
  systems: manual and background installation, Tailscale (with `tests/fake_tailscale.py`), health check, and removal. `test_installer` covers the questions.

### Known issues at time of writing
* Tests that create directories Hilait will validate must create them with
  `mode=0o700`; otherwise the POSIX privacy check fires first on runners with
  the usual 022 umask (this broke CI after `d008b57`, fixed in the next commit).
* A hostile agent can capture the saved sudo password in an account it controls (see §7).
* Releases are not signed, and the updater installs the newest matching dependencies from PyPI.
* Deletion markers in the audit log are never removed, and every record is a file of its own.

---

## 14. Invariants to preserve when changing code

1. Agents never receive hostnames, usernames, passwords, passphrases, sudo
   passwords, or private keys. Uploaded private keys are
   never returned to the browser either and never touch disk unencrypted. `public_profile(agent=True)` is the only
   profile view agents get.
2. Credentials are sent over SSH only after the host-key fingerprint matches
   a human-trusted value.
3. Each approval opens a fresh SSH session bound to one grant; grants are
   never widened (scope, tier, or machine) after approval.
4. Authorization is per agent × machine × tier and invalidated by credential
   revision changes.
5. Human keystrokes are never stored verbatim; secrets never enter audit
   records deliberately.
6. Every agent-visible operation is audited before/after it runs, and
   operational tools pass through `AgentRuntime.owned(...)`.
7. Secret files are written atomically, mode 0600, and refused if symlinked
   or shared; the data dir must be 0700.
8. Session tokens never appear in URLs. Invitation tokens appear only in the fragment (`#setup=`, `#add=`),
   which browsers do not send to the server.
9. The data key is never written to disk, logged, or returned; there is no way in without a passkey and no
   recovery. Do not add one. A backup exists only under its passphrase. The one unencrypted way out is the activity log
   export, which the owner must choose and confirm with a passkey.
10. The browser UI loads nothing from third-party origins.
11. Server-side transfer locations are chosen by Hilait, never by an agent
    or a typed approval field, and are separate per agent × machine × tier
    (so they cannot bridge tiers that `copy` keeps apart).
12. Actions that grant or widen access go through `require_passkey()` in
    server.py (grant approve, sudo approve, authorization create/extend,
    file-access widening). So do the `ALWAYS` actions, which include agent token approval. The browser side is
    automatic: `api()` in app.js/approve.js routes through
    `HilaitPasskey.attach()`, whose `stepFor()` must list every such
    endpoint. Narrowing actions (reject, pause, revoke) never require one.
13. Every HTTP response passes through `SecurityMiddleware`; JSON bodies over
    2 MiB are refused (only `/api/transfers/file` and `/api/backup/restore` stream). The page CSPs stay
    `'self'`-only, including `connect-src`.
14. In-app updates: the service only writes a version number to `update/request.json`; the root updater builds the
    download URL from its own config (fixed repo, `archive/<commit>.zip`) using the commit recorded for that version in
    `releases.json` on GitHub; it accepts only versions listed there. Never let the service pass URLs, paths or commands to the updater. The transfer-folder drop-in uses only the root-owned `transfer_dir` in `/etc/hilait/updater.json` (from the unit at install time), never `transfer-settings.json`, which the service can write. The updater runs as root and must never write into a folder the service controls. Bump `UPDATER_VERSION` whenever updater.py changes: installed updaters replace themselves only with a higher version.
15. Web Push only ever posts to subscription endpoints on the push-service
    allowlist in `push.endpoint_allowed` (HTTPS, port 443, known hosts), so the
    subscription API cannot turn Hilait into a request proxy; payloads are always
    encrypted per device and carry no secrets. The restart notice names nothing.
16. The saved sudo password is typed only into the human's own sessions (never a
    grant's session, so agents still go through `request_sudo` approval), only at
    a visible password prompt, only after a passkey check, and is never sent
    to the browser or written to the audit log in clear.
