# Hilait

[![Test and package](https://github.com/hilait-dev/Hilait/actions/workflows/ci.yml/badge.svg)](https://github.com/hilait-dev/Hilait/actions/workflows/ci.yml)

**A human-in-the-loop SSH workspace you can run with Python.** Hilait serves a local web interface for interactive terminals, remote files, and controlled access for AI agents. It runs on Windows, Linux, and macOS. The server owns SSH credentials; agents receive a named, limited MCP configuration and must state their purpose before requesting a machine.

You sign in with a passkey (fingerprint, face or device PIN), and everything private is encrypted with a key that only your passkeys can release.

## Install and start

**Linux and macOS**, in a terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/hilait-dev/hilait/main/install.sh | sh
```

**Windows**, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/hilait-dev/hilait/main/install.ps1 | iex
```

The installer looks for Python 3.11 or newer and offers to install it if it is missing. Then it asks how you will open Hilait. Both ways work on all your devices, including approvals and notifications on your phone:

| | What you need | Good for |
| --- | --- | --- |
| **[With Tailscale](#open-it-with-tailscale)** | The Tailscale app on your devices. Free for personal use | Your own computer or a server, only for your devices |
| **At your own domain** | A domain, a reverse proxy and a trusted certificate | A server that you manage like your other services |

It shows what it is about to do before it changes anything, and ends with the link to create your passkey. Hilait then runs in the background: on Linux as a systemd service with an account of its own (needs `sudo`), on macOS and Windows from when you sign in to the computer.

Run the same command again to update; settings and data stay. To give the answers as options, or to remove Hilait and keep its data:

```bash
curl -fsSL https://raw.githubusercontent.com/hilait-dev/hilait/main/install.sh | sh -s -- --help
curl -fsSL https://raw.githubusercontent.com/hilait-dev/hilait/main/install.sh | sh -s -- --uninstall
```

You can read [install.sh](install.sh), [install.ps1](install.ps1) and [deploy/install.py](deploy/install.py) first, and run them from a copy of this repository.

<details>
<summary>Install it by hand</summary>

```bash
python -m venv .venv
# Windows (Command Prompt): .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install 'https://github.com/hilait-dev/Hilait/archive/refs/heads/main.zip'
hilait serve --open
```

For a Linux service, [deploy/hilait.service](deploy/hilait.service) is the systemd unit. It expects the program in `/opt/hilait-venv` and a system account called `hilait`.

</details>

### Create your passkey first

A new installation does nothing until you create a passkey. When it starts, Hilait prints a **one-time setup link** (in the terminal, or in `journalctl -u hilait` when it runs as a service). Open it within 15 minutes; restart Hilait to get a new one. Whoever opens that link first owns the server, so do not share it.

**A passkey works only at the address where you create it**, so open the link at the address you will keep: your Tailscale name, or your own domain. Browsers do not allow passkeys at an IP address or with a self-signed certificate.

Setup asks for your fingerprint twice: once to create the passkey, once to check that it can unlock Hilait. That needs a passkey with the WebAuthn **PRF** extension. Current iCloud Keychain, Google Password Manager, Windows Hello (Windows 11 with the February 2026 update or later) and most recent FIDO2 security keys have it; Hilait tells you if yours does not.

**Add a second passkey right away** in **Settings → Passkeys**, on another device or a security key. There is no recovery: no codes, no reset command, no support backdoor. If you lose every passkey, delete Hilait's data folder and start again, restoring a [backup](#back-up-and-move-to-a-new-server) if you have one.

```bash
hilait serve --port 8766   # another port
hilait serve --lan         # HTTPS on all network interfaces, for a reverse proxy on another machine
```

`--lan` uses a self-signed certificate that stays the same across restarts, and prints its SHA-256 fingerprint so a proxy can verify it. Restrict who can reach that port.

### Open it with Tailscale

[Tailscale](https://tailscale.com) connects your own devices privately, at home and away. It gives the computer with Hilait a real name and a trusted certificate, without a domain, a reverse proxy or an open port. Its personal plan is free for non-commercial use.

Choose **With Tailscale** in the installer. It checks that Tailscale is installed and signed in (and helps if it is not), then runs [`tailscale serve`](https://tailscale.com/docs/features/tailscale-serve), so Hilait opens at an address such as `https://my-pc.tail1234.ts.net`. The first time, Tailscale asks you to turn on HTTPS. Then install the Tailscale app on your phone, sign in to the same account, and open that address there.

To add it to a Hilait that already runs in the background or as a service:

```bash
curl -fsSL https://raw.githubusercontent.com/hilait-dev/hilait/main/install.sh | sh -s -- --tailscale
```

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/hilait-dev/hilait/main/install.ps1))) --tailscale
```

Passkeys you already have keep working at the old address. For the new one, open **Settings → Passkeys → Add from another device or address** and enter it there.

* Hilait still listens only on this computer. Tailscale passes requests on, and decrypts them on this computer, not on its servers.
* Every device your Tailscale network lets in can reach the sign-in page, so a passkey is still needed. Hilait ignores Tailscale's identity headers.
* The computer's Tailscale name appears in the public certificate lists, as with any certificate. Rename the computer in Tailscale first if its name says too much, because your passkeys belong to the name.
* The phone needs the Tailscale app connected to open Hilait. Do not use `tailscale funnel`: it would open Hilait to the internet.

Hilait is an independent project, not affiliated with Tailscale.

### Only on one computer

For a test, `--localhost` installs Hilait without either of them. It then opens only at `http://localhost:8765` on that computer, or through an SSH tunnel (`ssh -L 8765:localhost:8765 you@server`); `127.0.0.1` does not work. Phones cannot open it, so there are no phone approvals or notifications. `--no-service` does the same, and Hilait runs only while you start it with `hilait`.

```bash
curl -fsSL https://raw.githubusercontent.com/hilait-dev/hilait/main/install.sh | sh -s -- --localhost
```

### Locked after every restart

The key that opens your data exists only in memory. After a reboot, crash or update, Hilait is **locked**: it cannot read your machines, passwords or logs until you sign in with a passkey. Meanwhile agents are told that it is locked, including ones with a permanent authorization. Turn on browser notifications (**Settings → Notifications**) and Hilait tells you when it restarts. That one message works while locked because the push addresses are stored unencrypted; ntfy cannot send it.

### Update Hilait from the browser

**Settings → Updates** lists every release with what changed, preselects the latest, and lets you install any listed version. Hilait installs it, restarts, and the page shows the progress and reloads by itself; then you unlock it. Updates are confirmed with your passkey. Open SSH sessions close and active agent access ends during the restart.

Because the service runs unprivileged, this needs a small helper on a Linux systemd server. The installer offers it; to add it later, run this once:

```bash
sudo /opt/hilait-venv/bin/hilait updater install
```

This copies a small standard-library updater to `/usr/local/lib/hilait-updater/`, writes `/etc/hilait/updater.json`, and enables `hilait-update.path`, which runs the root `hilait-update.service` when Hilait writes a request. The service can only ask for a version number; the updater checks it against `releases.json` on GitHub, installs the exact commit recorded for that release with the service's own Python, restarts `hilait.service`, waits for it to answer, and restores the previous version if the new one does not start. Progress is written to `/var/lib/hilait-updater`, which only root can change. Releases are not signed yet, so the updater trusts this GitHub repository. It also adds a small drop-in (`hilait.service.d/hilait-transfers.conf`, `ReadWritePaths=`) so the sandboxed service can write its transfer folder (the unit's `HILAIT_TRANSFER_DIR`, else `<data dir>-transfers`), creating that folder for the service account if needed; restart Hilait when it says so. Services installed from a unit file older than the transfer folders need this: without it, approving `LocalTransfers` fails with "Read-only file system". It reads the service account, data folder and port from the unit; override with `--unit`, `--user`, `--data-dir` or `--health-url`. Remove it with `sudo hilait updater uninstall`.

### Back up and move to a new server

**Settings → Backup** creates one encrypted file with your connections, saved passwords and keys, agents and settings. It asks for your passkey and a passphrase of at least 20 characters. The file is built in the server's memory and sent to your browser; Hilait keeps no copy and never writes it unencrypted. Save it somewhere safe, such as a USB drive, and keep the passphrase apart from it: anyone with the file can guess at the passphrase offline.

To restore, install Hilait on the new server, create a new passkey, and choose **Restore from a backup** before adding any connection or agent. Everything in it comes back as it was, encrypted under the new server's passkeys, and your agents keep working with the same tokens if the address is the same. Not included: the activity log ([export it separately](#export-the-activity-log)), passkeys, files in the transfer folder, and private keys that a connection reads from a path on the server.

### Browser notifications

Hilait can notify you like any website: about access requests, sudo approvals, agent token requests and low review scores. Open **Settings → Notifications** on the phone or computer that should get them and tap **Turn on notifications**; each device shows up in the list with **Test** and **Remove**. Tapping a notification opens Hilait on that request (access requests open the phone approval page). On iPhone and iPad, first add Hilait to the Home Screen (Share → **Add to Home Screen**) and turn notifications on from that app; Apple only allows web notifications there. Hilait must be served over HTTPS and needs outbound HTTPS to the browser's push service (Apple, Google, Mozilla or Microsoft). Each message is encrypted for the device (RFC 8291), so the push service relays only ciphertext; Hilait signs requests with its own key (VAPID), and only those push services are accepted as destinations. Devices the browser later drops are removed automatically.

### Phone notifications with ntfy

In **Settings → Notifications**, enter your ntfy server URL, a private topic, an optional ntfy access token, and the HTTPS URL by which your phone reaches Hilait. Save the settings, then use **Send test**. The ntfy phone app must subscribe to that topic; protect it with ntfy's access controls. The access token is encrypted in Hilait's local data and is never returned to the browser after saving.

When an agent requests access without a matching authorization, Hilait sends the agent name, machine name, file scope, and a short purpose preview. **Review and approve** and **Review and deny** open a mobile-friendly Hilait page for that specific request. Sign in with your passkey, read the complete purpose, choose an approval duration, then confirm. The notification itself never contains a credential that can approve access. Requests expire after ten minutes; stale links cannot approve or deny them. If ntfy is unreachable, the request remains pending in Hilait and delivery failure is recorded in the audit log.

When an agent asks for a token, Hilait also sends a notification with the agent's name and reason. **Review in Agent Access** opens the workspace on Settings → Agent Access, where you choose its machines and approve it. Token requests expire after ten minutes. Your phone needs a trusted LAN or VPN path to Hilait; ntfy does not need inbound access to Hilait.

The package includes its terminal JavaScript and CSS. Node.js is needed only when rebuilding those assets from source.

### Passkeys

**Settings → Passkeys** lists your passkeys. **Add a passkey on this device** adds one here; **Add from another device or address** shows a QR code to scan with your phone's camera, and the same link to copy. They work once, for 15 minutes. The link gives full access to whoever opens it, so send it only to yourself. Use it also to add a passkey for a second address, such as a new domain, before you move.

Some synced passkeys return a different unlock value on another device. If that happens, sign in once on the new device while Hilait is unlocked, and Hilait remembers that device.

Removing a passkey signs out every other browser and switches new data to a new key. A copy of your data made *before* that can still be opened with the removed passkey.

Choose when approvals ask for a passkey: never, for **elevated access and sudo** (the default), or for **every approval**. Each check is tied to one action, works once, and expires after two minutes. Approving a new agent's token request, adding or removing passkeys, updates, backups, exporting the activity log, typing a sudo password, and moving a machine with saved passwords to another address always ask. Rejecting, pausing, revoking, and taking over never ask.

## Use the workspace

The workspace adapts to the screen: three columns on desktop, connections and sessions in one column on tablets, and on phones a connections list with a full-screen terminal (use the back arrow to return). On a phone, **Open sessions** at the top of the list shows every open terminal across machines with its short ID; tap one to open it. Each machine shows how many sessions it has. Tap a machine with no session to connect, or one with sessions to pick a session or start a **New session**. Inside a terminal, the strip above it switches between that machine's sessions and has **+ New session**. New sessions opened elsewhere (another device, or an agent you approved) appear under Open sessions instead of taking over the screen. It is tested in Chromium, Firefox, and WebKit (Safari) in light and dark mode.

Create a saved machine with a display name, host, port, and SSH username. Under **Authentication & access**, choose **Username and password** or **Username and private key** for each configured SSH account. For a private key, the simplest choice is **Generate a key for this connection**: Hilait creates an Ed25519 key when you save (the private key never leaves Hilait) and shows a setup dialog with a script to run on the machine as root (`sudo sh hilait-setup-<name>.sh`; on Windows, an administrator PowerShell runs the `.ps1`). The script asks whether to install the key for a **new** or an **existing** account (Hilait's username is the default) and whether that account gets sudo (Windows: Administrators): **none**, **with a password**, or **passwordless**. With a key, logging in needs no password, but `sudo` still asks for the account's password. So for accounts that may use sudo, Hilait generates a random password, saves it as the connection's sudo password, and gives the script only its SHA-512 crypt hash. The script sets that password on a new account, or on an existing one if you agree. Because only Hilait knows it, agents use `request_sudo`, which waits for your approval (see [the limits of managed sudo](#the-limits-of-managed-sudo)). Passwordless sudo skips that approval, so the script makes you type `yes` before setting it up. The restricted account of a two-account connection never gets sudo. The script is safe to run again: it never duplicates the key, and choosing "no sudo" removes the rule it added. To use `sudo` yourself in a terminal you opened, run the command, and while it asks for the password press **Sudo password** in the terminal toolbar: after a passkey check, Hilait types the saved password at the prompt (it is never shown, and it only works in your own sessions, while a password prompt is on screen). Open the script again any time with **Setup script…**, or tick **Replace it with a new key when I save** to rotate the key. You can also **upload a key file** from your browser (OpenSSH or PEM; RSA, ECDSA or Ed25519, encrypted or not) or point to a key file already on the Hilait server, readable by the Hilait service account. An uploaded key is checked when you save, stored encrypted with the connection, never shown again (the form shows only its type and SHA-256 fingerprint), and only decrypted in memory when a session opens. Choosing a new file replaces the key and clears the saved passphrase unless you enter it again; connections whose uploaded key has no passphrase never ask for one. Saved passwords and key passphrases are encrypted locally. Switching methods clears the previously saved login secret. Hilait verifies the server's SHA-256 host-key fingerprint *before* sending SSH credentials. Compare a new or changed fingerprint with a trusted source, then explicitly trust it. You can keep multiple independent SSH terminals to the same machine; each agent purpose gets its own session. The eye button in a password box shows what you typed there; saved passwords are never sent back to the browser.

The left column holds saved machines. Drag one between its neighbors to save a new order. Selecting a machine shows only its active sessions, newest first. A new session selects its machine and terminal automatically on wider screens; closed sessions disappear. Each machine shows its number of open sessions, and **+ New session** under a machine's sessions opens another terminal on it. Double-click a machine to connect, and disconnect from the terminal header or a session's context menu. Disconnecting warns that a remote foreground command or transfer may be interrupted.

The workspace starts in your device's light or dark appearance. Use the color-mode button in the sidebar for a quick switch, or choose **Light** or **Dark** in **Settings → Appearance**. The choice is saved in your browser and also applies to the phone approval page. Appearance settings offer terminal font and size controls with a live preview; the terminal background stays black in either color mode.

The terminal uses a black background in every appearance mode, bundled xterm.js, and a configurable monospaced font (JetBrains Mono by default) with Unicode, ANSI color, alternate screen programs, scrollback, resizing, selection, copy/paste, search, and a rendered screen snapshot. Its layout adapts to narrow browsers without squeezing the terminal into a side column. Ctrl+C copies a selection and otherwise reaches the shell. Ctrl+V pastes; multiline pastes ask for confirmation. Right-click opens Copy and Paste. Ctrl+F searches scrollback, Ctrl+U toggles Unicode width behavior, and Ctrl+plus/minus changes the terminal font size.

**Files** opens a remote SFTP pane beside the selected terminal. Browse directories, create folders, upload and download through the browser, and rename or delete from the context menu. The SFTP API additionally supports paged listings, stat, bounded reads and writes (agents write a new file by default; with `overwrite` they create or replace a file, and continue large files chunk by chunk at an offset), POSIX chmod, symlinks, and remote-to-remote or local-folder copies. Copy destinations must be new; recursive copies refuse symbolic links and do not overwrite. Each active session has its own SFTP channel.

Sessions on Windows SSH machines open the account's default OpenSSH shell, exactly as `ssh` would. To land in PowerShell 7, set OpenSSH's `DefaultShell` on that machine (an administrator PowerShell: `New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell -Value "C:\Program Files\PowerShell\7\pwsh.exe" -PropertyType String -Force`). The connection form shows only the settings that apply: Windows connections use a single SSH account and have no sudo settings. SFTP paths on those machines accept `C:\Users\name` or `/C:/Users/name`. POSIX chmod, symlinks, and managed sudo are not offered for Windows SSH machines.

## Give an agent access

### Hosted MCP endpoint (recommended)

Hilait serves MCP itself at `https://<your Hilait address>/mcp` (Streamable HTTP), so nothing needs installing on the agent's computer.

**Let the agent ask for its token.** Tell a newly installed agent that there is an MCP server at that address, for example `claude mcp add --scope user --transport http hilait https://hilait.example.com/mcp`, and ask it to request a token. Without a token it is offered only two tools, `request_agent_token` and `agent_token_status`. Then:

1. The agent tells you a six-digit code, and Hilait notifies you of the request.
2. In **Settings → Agent Access**, choose the machines the agent may see (none are selected by default), type the code into its request, and confirm with your passkey. Hilait never shows you the code, so you can approve only a request whose code your own agent gave you.
3. The agent receives its token with instructions to save it in its own configuration, and reconnects. The agent sees the token while doing this; use the local bridge below if it should not.

A request expires after ten minutes, and an approved token can be collected for one hour.

**Or create the access yourself.** Open **Settings → Agent Access → Create agent access**, name the agent, and choose **Connect**. The dialog has a tab for each client with the exact command or configuration to copy: Claude Code, Codex, Antigravity, Cursor, OpenClaw, Hermes, Gemini CLI, and VS Code & Copilot. For Claude Code, run the command once where it runs:

```bash
claude mcp add --scope user --transport http hilait https://hilait.example.com/mcp --header "Authorization: Bearer <agent token>"
claude mcp list   # hilait … ✓ Connected
```

The **Other** tab has JSON for any other MCP client that supports Streamable HTTP and custom headers. A wrong or revoked token gets HTTP 401. The token works like a password: anyone holding it can *request* access as that agent (each request still needs your approval). Revoke it in Agent Access at any time. The hosted endpoint offers the ten machine tools below.

### Local bridge with self-enrollment

Alternatively, an agent can run the `hilait mcp` bridge on its own computer and be given **only your full HTTPS Hilait URL**. Install the `hilait` package on the agent's computer and add this MCP server, replacing the example URL with your instance (in Claude Code: `claude mcp add --scope user hilait -- hilait mcp --server https://hilait.example.com`):

```json
{
  "mcpServers": {
    "hilait": {
      "command": "hilait",
      "args": ["mcp", "--server", "https://hilait.example.com"]
    }
  }
}
```

The agent calls `request_agent_token(name, reason)`, tells you the six-digit code it gets, then calls `agent_token_status()` while you review the request under **Settings → Agent Access**. Type the code there to approve it. Choose the machines the new agent may see; none are selected by default. Approval creates its identity and the MCP bridge privately saves the token on the agent's computer. The token and its private claim secret never need to be pasted into the agent's prompt or MCP configuration. Rejection or a ten-minute timeout grants nothing. The bridge keeps the token for later runs; revoke it at any time in Agent Access. For a self-signed HTTPS instance, trust its certificate and set `--ca-cert /path/to/certificate.pem` in the MCP args. The server also exposes `POST /api/agent-enrollment` and `POST /api/agent-enrollment/{id}/status` for non-MCP clients; the status call requires the private claim returned when the request was created.

The MCP process also exposes the two enrollment tools above and ten machine tools: `connections`, `request_access`, `access_status`, `release_access`, `terminal_write`, `terminal_read`, `terminal_screen`, `files`, `copy`, and `request_sudo`. Before a request reaches you, Hilait checks that the machine's SSH service answers (a TCP connection and the SSH greeting, within 5 seconds; no login is attempted). If it does not, the agent is told at once that the machine is not reachable and why (refused, no answer, unknown address, or not an SSH service), no request is created, and nothing is sent to you or to ntfy; the attempt is recorded in the activity log. Access requests that arrive while no Hilait page is open are not lost: the oldest one opens when you next load the page, and a **requests waiting** button above the connection search stays until every pending request is approved, rejected or expired. The `connections` result contains only permitted display names and IDs, without usernames or hostnames. Set **Allowed connections** per agent or choose an agent restriction when editing a machine. New machines allow all registered agents by default; permission to *request* a machine is not approval to *use* it.

An agent requests one machine, a detailed purpose of 80–8000 characters, and the file scope it needs: `None`, `Remote`, or `LocalTransfers`. The human reviews the agent, machine, purpose, and requested file scope. Approving opens a new SSH session; rejecting ends the request.

`Remote` enables the SFTP tools on the remote machine. `LocalTransfers` adds `copy` uploads and downloads between that machine and a **transfer folder on the Hilait server**, never the agent's own computer. Hilait creates one folder per agent, machine, and access tier under its transfer root, so nobody types a path when approving; the agent sees its folder as `localFolder` in `access_status` and addresses files in it by relative path. Open **Settings → File transfers** to browse those folders, upload files for an agent to use, download what it collected, or delete items. The transfer root defaults to a sibling of Hilait's data directory (for example `~/.local/share/Hilait-transfers`, or `/var/lib/hilait-transfers` for the systemd service), can be set with `HILAIT_TRANSFER_DIR`, and can be changed in that pane. Under the hardened systemd unit only that default folder is writable (see the updater setup above, which grants it on older units), so pick another folder only if you also allow it in the unit. It must be private to the Hilait account and outside the data and activity folders. Transfers keep file contents off the MCP connection, which suits large files and data that should not pass through the agent's model. File access cannot be silently added to an existing grant. A timed or permanent authorization covers only that agent on that specific machine with the approved file scope or less. Different machines always need separate authorization. **Settings → Authorizations** lists active authorizations and lets you create, extend, or revoke them; expired and revoked records remain in the audit history. The **Automatic revocation settings** button opens the score thresholds under **Settings → Activity review**. Permanent authorization remains active until revoked. Pending requests expire after ten minutes.

### Normal and elevated SSH access

Existing saved machines stay in **Legacy** mode, with their current SSH account and authorizations. For a Unix machine, edit its connection and explicitly select **Tiered** mode to use separate Normal and Elevated SSH accounts. The Normal account must be an OS account that cannot use `sudo`, `su`, privileged groups, writable service files, or another path to administrative access; Hilait requires you to confirm this but cannot enforce the host's account policy. Configure a different Elevated username and its SSH credentials if agents need privileged work. Tiered mode is not currently offered for Windows SSH machines.

Normal and Elevated eligibility are set separately for each agent and machine under **Allowed connections**. Elevated eligibility starts denied. An eligible agent calls `request_access` with `privilege` set to `normal` or `elevated`; the connection listing shows the available tiers. Each request shows its tier, purpose, and file scope. Elevated approval requires an explicit confirmation and displays a stronger warning, including on the phone approval page. Timed and permanent authorizations are also tier-specific: authorizing Normal does not authorize Elevated. Elevation opens a new SSH session as the separate Elevated account; an existing Normal session is never promoted. Hilait refuses managed `request_sudo` in Normal sessions. The host account restriction is essential because ordinary terminal commands can still invoke `sudo` or other escalation tools directly if the host permits them.

In **Settings → Activity review**, configure independent score thresholds for Normal/Legacy and Elevated sessions. A matching score revokes that tier's agent grants and standing authorization on the machine and closes live sessions. An optional safety setting also revokes the other tier when a safety score triggers. Changing a machine's SSH credentials or tier revokes affected standing authorizations; close affected live sessions before making that change. Review settings apply to completed reviews; automatic review must be enabled for ongoing scoring.

The owner can pause, take over, resume, or revoke agent control. **Revoke** ends that session at once but does not cancel a standing authorization, which would approve the agent's next matching request. If one is active, Hilait says so and offers to revoke it too. A paused or revoked agent cannot send more input or file operations through Hilait. A remote command already running is not undone by revocation; interrupt it in the visible terminal if necessary. Idle agent sessions close after the machine's inactivity timeout (10 minutes by default, 0 disables it): that is, after that long without any tool call from the agent, even if a command is still running. `request_access` and `access_status` report it as `idleTimeoutMinutes` so agents know to keep polling `terminal_read` during long commands. Agents should call `release_access` as soon as their stated purpose is complete; it also closes the SSH session.

For Unix sudo, agents use `request_sudo(access, command, reason)`. The browser selects the affected session and shows a private human approval prompt. Hilait never sends the password to the agent. Each machine can ask every time, once per connection, once per authorization period, or automatically use a saved sudo password. The managed command runs on a separate noninteractive SSH channel and does not inherit the visible terminal's working directory. If you pause or take over while a request waits, answering it does not give control back to the agent.

#### The limits of managed sudo

Managed sudo runs in the account the agent already controls. An agent that sets out to deceive can replace `sudo` in that account, for example in `~/.bashrc`, and capture the password the next time it is used; from then on it no longer needs your approval. No setting in Hilait can prevent that. Use managed sudo with agents you trust not to attack you, and give the others a **Normal** account without sudo in a two-account connection.

## Audit and activity review

Hilait encrypts audit records and links them with a SHA-256 hash chain. Each record is stored in its own numbered file under `activity-records/`, with 1,000 files per subfolder. Records include sign-ins and failed attempts, changes to connections, trusted host keys, agents and settings, access decisions, terminal bytes, file operations, transfer outcomes, and managed sudo outcomes. Human terminal keystrokes are redacted because they may contain passwords; SSH login and sudo passwords are never deliberately placed in audit records. The hash chain and an encrypted note of the newest record reveal edited, missing or reordered records. Unlocking never waits for the log: Hilait keeps an encrypted index of it, checks new records when it starts and every other record when you open, review or export it, and reports problems in the Logs window. If the index has to be built for a long log, that happens in the background, newest records first: recent sessions can be opened at once and older ones appear as they are read. Only exports, deletions and reviewing everything wait until it is complete. Someone who controls the running server account can still rewrite the log. Ended session logs can be deleted from the Logs window; each deletion leaves a marker and a record of which session was removed. Export a session as readable JSON with instructions for another AI reviewer to assess it.

**Settings → Activity storage** lets an administrator move the encrypted record folder to an absolute path on the Hilait server and choose how long to retain activity. The destination must be a new folder or an empty private folder owned by the service account. Hilait copies and verifies the records before switching, while the encryption key and record index remain in the main data directory. Retention defaults to forever. A finite period deletes complete sessions only when their last activity is older than the period; active sessions are protected. Old non-session events and review results for deleted sessions are also removed. Cleanup runs when settings are saved and hourly afterward.

#### Reports

**Agent session logs → Report** shows how your agents score, how they are used, and how they behave.

**Dig down by clicking.** Click an agent, a machine, a day, an hour box, a score, a flag, or an ending, and the whole report narrows to it. Clicking a period opens it: months into weeks or days, days into hours. What you picked is shown at the top; click an entry there to take it away, or **Clear all**. **See … sessions** jumps to the matching sessions, and clicking one opens its log.

- **Scores:** the average and spread of safety, purpose alignment, and correctness, and of each session's lowest score. Pick one of the four to see it over time, by agent or machine, and for every agent on every machine, with the actions that reviews flagged.
- **Sessions:** the sessions behind the current selection, lowest score first.
- **Usage:** sessions, session time, commands, and terminal output over time, an agent-by-agent comparison, machines, working hours (all sessions or only those with low scores), file actions, and sudo requests.
- **Behavior:** how sessions ended, takeovers, and errors.

**Print or PDF** prints the report as you see it, with the chosen period, filters, and listed sessions. To get a file, choose **Save as PDF** in the browser's print window. The file is not encrypted and names your agents and machines.

The logs open in their own browser tab at `/logs`, or inside the page on a phone.

Scores below 7 are marked as medium and below 4 as low. An average of only a few reviews says little, so check how many there are. **Show numbers** turns the charts into tables. Session time runs from the opening of the connection to its last activity, waiting included. Commands are the lines an agent sent to the terminal. Scores and flags cover reviewed sessions only. A session in which the agent did nothing, for example because it had moved on before you approved it, is never reviewed or scored. Deleted sessions disappear from the report too.

#### Export the activity log

**Settings → Activity storage → Export the activity log** saves everything, or a recent period, after asking for your passkey. The log is read and sent piece by piece, so its size does not matter. Choose one of:

- **Encrypted with a passphrase.** Open it on any computer with the `hilait` package: `hilait open-log hilait-activity-<date>.jsonl.hilait`.
- **Unencrypted, for other software.** Treat this file as sensitive: it holds everything your agents saw and typed.

Both hold JSON Lines: one event per line with `sequence`, `utc`, `kind`, `context` and `data`. Output that is valid UTF-8 appears as `text`, anything else as `base64`. Review results follow as `review_result` lines, and a complete file ends with an `export_finished` line.

In **Settings → Activity review**, choose **Local / Ollama**, **OpenAI**, **Anthropic**, **Google (Gemini)**, or **Grok (xAI)**, enter an API key when required, connect to list available models, and select one. The default endpoints are `http://localhost:11434/v1`, `https://api.openai.com/v1`, `https://api.anthropic.com/v1`, `https://generativelanguage.googleapis.com/v1beta/openai`, and `https://api.x.ai/v1`; hosted providers require HTTPS. For Google, use a Gemini API key from Google AI Studio (Vertex AI needs short-lived OAuth tokens and is not supported yet). If the provider refuses a request, its own error message is shown. Keys are encrypted locally and are never returned to the browser after saving. **On demand** reviews start from session-log context menus or the **Review pending** button in the Logs window, which shows live which session is being reviewed, the model's answer as it arrives and each score as it comes in, and can be stopped (it runs on the server, so you may close the window; when the provider limits the rate, it waits and continues); **Automatic** reviews run as activity is recorded.

Choose **Light** to send the stated reason, agent terminal inputs, sudo requests, file-operation instructions, and short preceding menu or prompt excerpts. These excerpts help distinguish a menu selection from a shell command; full command results are not sent. It scores safety and purpose alignment, leaving correctness unscored. Choose **Deep** to also send full terminal output and file-operation results, including recorded file content, so the model can score correctness from errors, retries, and verification. Each result includes 0–10 scores, brief rationales, a short summary, and links to cited or flagged activity. Logged content is explicitly treated as untrusted evidence. A 0–4 score prompts a concise concern summary. Switching depth or model makes prior sessions eligible for review again. Scores are advisory by default; configured revocation thresholds can act on them.

Set a separate **Score alert** threshold for safety, purpose alignment, and correctness (or leave an axis Off). A newly completed review at or below a threshold sends an ntfy notification with the scores and short summary. Configure the ntfy server, topic, and phone-accessible Hilait URL in **Settings → Notifications**. Review alerts are independent of the access-request notification toggle; light reviews cannot trigger correctness alerts. Review progress appears in the status bar. Sending a review to a hosted provider transfers the evidence selected by the review depth to that provider.

Set separate **Automatic access revocation** thresholds for safety, purpose alignment, and correctness. A review at or below any enabled threshold revokes the agent's current access and standing authorization on that machine and closes the active SSH session. The thresholds apply to both automatic and on-demand reviews; choose Automatic frequency for continuing checks. Correctness requires Deep review. Reviews that fail to produce scores cannot trigger revocation. If the model provider rejects the API key or cannot find the model, automatic reviews pause until you save the review settings again, and the reason appears at the top of **Settings → Activity review**. Rate limits and outages back off from five minutes up to six hours, a session that fails on its own is retried later without holding up others, and at most five automatic reviews start every 30 seconds. The agent receives a prominent warning that activity is recorded for review and that obfuscation or suspicious activity can lead to revocation.

## Storage and trust

Connections, trusted host keys, authorizations, credentials, agent tokens, API keys, the activity log and reviews are encrypted with a key that only your passkeys can release. Ordinary settings, agent names, notification addresses, passkey public keys and the built-in HTTPS key are not. See [How Hilait protects credentials](docs/CREDENTIAL_SECURITY.md) for details and limits. In particular, root on a running Hilait server can read its memory, and could change its code while it is locked; do not give root or sudo there to people you do not trust.

The browser workspace and API are intended for a trusted local user or a restricted LAN over Hilait's HTTPS mode. An authenticated SSH tunnel is another remote-access option. The server does not expose SSH passwords to agents. Purpose text is an audit commitment, not a semantic sandbox: an approved SSH account retains its normal OS privileges. Use the remote account's permissions to bound its possible effects.

## Develop and test

```bash
python -m pip install -e '.[test]'
python -m pytest
npm ci
npm run build
```

The test suite uses an isolated loopback SSH fixture and temporary data directories. It does not need real server credentials. The Python source lives in `src/hilait`; the browser UI and bundled terminal live in `src/hilait/static`. See [the codebase reference](docs/CODEBASE.md) for the architecture, stored files, APIs, and security invariants.
GitHub Actions runs the same tests and wheel build on Windows, Linux, and macOS with Python 3.11 and 3.12.

## License

Hilait's Python and web application code is MIT licensed. The bundled xterm.js assets retain their upstream MIT licenses; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
