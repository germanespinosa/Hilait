"""Setup scripts that install a Hilait-generated SSH key on a machine.

The admin downloads a script from the connection form and runs it on the target machine as root
(Unix: ``sudo sh hilait-setup-<name>.sh``; Windows: an elevated PowerShell). The script asks:

* whether to use a **new** or an **existing** account (the account name saved in Hilait is the default),
* whether that account gets **sudo** (Windows: Administrators): none, with a password, or passwordless.

It then installs Hilait's public key in that account's ``authorized_keys``. For "sudo with a password"
Hilait has already generated a random password and saved it as the connection's sudo password; the
script carries only its SHA-512 crypt hash (``$6$...``), so the plain password is never written into the
script and an agent does not know it. That is a safeguard against accidents, not against a hostile agent: one that
controls the account can replace ``sudo`` there and capture the password when it is next used. For real separation,
give agents a restricted account without sudo (two-account connections).
"""

from __future__ import annotations

import hashlib
import secrets
import string

_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
# Byte order used by SHA-512 crypt's final encoding (Drepper, "Unix crypt using SHA-256 and SHA-512").
_SHA512_ORDER = [(0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48),
                 (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13),
                 (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41)]


def _b64(b2: int, b1: int, b0: int, count: int) -> str:
    value = (b2 << 16) | (b1 << 8) | b0
    out = ""
    for _ in range(count):
        out += _ITOA64[value & 0x3F]
        value >>= 6
    return out


def sha512_crypt(password: str, salt: str | None = None, rounds: int = 5000) -> str:
    """Return a ``$6$`` SHA-512 crypt hash, as accepted by ``usermod -p`` / ``chpass -p`` / ``chpasswd -e``."""
    salt = (salt or "".join(secrets.choice(_ITOA64) for _ in range(16)))[:16]
    if any(ch not in _ITOA64 for ch in salt):
        raise ValueError("Salt characters must be from [./0-9A-Za-z].")
    p, s = password.encode(), salt.encode()
    b = hashlib.sha512(p + s + p).digest()
    a = hashlib.sha512(p + s)
    length = len(p)
    a.update(b * (length // 64) + b[: length % 64])
    i = length
    while i:
        a.update(b if i & 1 else p)
        i >>= 1
    a_digest = a.digest()
    dp = hashlib.sha512(p * length).digest()
    p_bytes = dp * (length // 64) + dp[: length % 64]
    ds = hashlib.sha512(s * (16 + a_digest[0])).digest()
    s_bytes = ds * (len(s) // 64) + ds[: len(s) % 64]
    c = a_digest
    for r in range(rounds):
        ctx = hashlib.sha512()
        ctx.update(p_bytes if r & 1 else c)
        if r % 3:
            ctx.update(s_bytes)
        if r % 7:
            ctx.update(p_bytes)
        ctx.update(c if r & 1 else p_bytes)
        c = ctx.digest()
    encoded = "".join(_b64(c[x], c[y], c[z], 4) for x, y, z in _SHA512_ORDER) + _b64(0, 0, c[63], 2)
    prefix = "$6$" if rounds == 5000 else f"$6$rounds={rounds}$"
    return f"{prefix}{salt}${encoded}"


def random_password(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _check(value: str, allowed: str, what: str, limit: int = 300) -> str:
    if not value or len(value) > limit or any(ch not in allowed for ch in value):
        raise ValueError(f"Cannot build a setup script: unexpected characters in the {what}.")
    return value


_KEY_CHARS = string.ascii_letters + string.digits + "+/=-_.: @"
_NAME_CHARS = string.ascii_letters + string.digits + "._-"


def unix_script(*, connection: str, username: str, public_key: str, role: str, password_hash: str | None,
                has_saved_sudo_password: bool, version: str) -> str:
    """POSIX sh script (Linux incl. BusyBox, FreeBSD) that installs the key and optionally sets up sudo."""
    if role not in {"single", "normal", "elevated"}:
        raise ValueError("Unknown account role.")
    _check(username, _NAME_CHARS, "account name", 32)
    _check(public_key, _KEY_CHARS, "public key", 800)
    if password_hash:
        _check(password_hash, _ITOA64 + "$=", "password hash", 200)
    label = "".join(ch if ch in _NAME_CHARS + " " else "_" for ch in connection)[:60]
    values = (f"CONNECTION='{label}'\nHILAIT_USER='{username}'\nHILAIT_KEY='{public_key}'\n"
              f"HILAIT_ROLE='{role}'   # single = one account; normal / elevated = two-account connection\n"
              f"HILAIT_PASSWORD_HASH='{password_hash or ''}'\nHILAIT_HAS_SUDO_PASSWORD='{'yes' if has_saved_sudo_password else 'no'}'\n")
    return _UNIX_TEMPLATE.replace("@@VERSION@@", version).replace("@@CONNECTION@@", label).replace("@@VALUES@@", values)


def windows_script(*, connection: str, username: str, public_key: str, version: str) -> str:
    """PowerShell script for Windows OpenSSH: new or existing local account, optional Administrators."""
    _check(username, _NAME_CHARS + " ", "account name", 20)
    _check(public_key, _KEY_CHARS, "public key", 800)
    label = "".join(ch if ch in _NAME_CHARS + " " else "_" for ch in connection)[:60]
    values = f"$Connection = '{label}'\n$HilaitUser = '{username}'\n$HilaitKey = '{public_key}'\n"
    return _WINDOWS_TEMPLATE.replace("@@VERSION@@", version).replace("@@CONNECTION@@", label).replace("@@VALUES@@", values)


_UNIX_TEMPLATE = r"""#!/bin/sh
# Hilait key setup for the connection "@@CONNECTION@@" (generated by Hilait @@VERSION@@).
#
# Run it on that machine as root:   sudo sh hilait-setup.sh
# It asks whether to use a new or an existing account and whether that account gets sudo, then
# installs Hilait's public key. It contains no private key and no plain-text password.
set -eu

@@VALUES@@
say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
# ask "question" default: the answer goes to REPLY. Reads the terminal, so it also works as "curl ... | sudo sh".
ask() {
  printf '%s ' "$1" >&2
  if (exec </dev/tty) 2>/dev/null; then IFS= read -r REPLY </dev/tty || REPLY=''; else IFS= read -r REPLY || REPLY=''; fi
  [ -n "$REPLY" ] || REPLY=$2
}
yes_no() { ask "$1" "$2"; case $REPLY in [Yy]|[Yy][Ee][Ss]) return 0 ;; *) return 1 ;; esac; }

[ "$(id -u)" = 0 ] || die "run this script as root, for example: sudo sh $0"
OS=$(uname -s)
exists() { id "$1" >/dev/null 2>&1; }
valid_name() { case $1 in ''|-*|*[!A-Za-z0-9._-]*) return 1 ;; *) [ ${#1} -le 32 ] ;; esac; }

say "Hilait key setup for $CONNECTION"
say ""

# 1. Which account ------------------------------------------------------------------------------
if exists "$HILAIT_USER"; then default_mode=2; else default_mode=1; fi
say "Hilait connects as '$HILAIT_USER'. Install its key for:"
say "  1) a new account (created now)"
say "  2) an existing account"
ask "Choose 1 or 2 [$default_mode]:" "$default_mode"
case $REPLY in 1|2) mode=$REPLY ;; *) die "answer 1 or 2." ;; esac
ask "Account name [$HILAIT_USER]:" "$HILAIT_USER"
user=$REPLY
valid_name "$user" || die "'$user' is not a valid account name."
if [ "$mode" = 1 ]; then
  exists "$user" && die "an account named '$user' already exists. Run again and choose 2 (existing account)."
else
  exists "$user" || die "there is no account named '$user'. Run again and choose 1 to create it."
fi

# 2. Sudo ---------------------------------------------------------------------------------------
sudo_mode=1
if [ "$HILAIT_ROLE" = normal ]; then
  say ""
  say "This is the restricted (normal) account of a two-account connection, so no sudo is set up."
else
  if [ "$HILAIT_ROLE" = elevated ]; then default_sudo=2; else default_sudo=1; fi
  say ""
  say "Sudo for '$user':"
  say "  1) No sudo"
  say "  2) Sudo with a password: only Hilait knows it, so agents ask for your approval"
  say "     (a hostile agent on this account could still capture it when it is used)"
  say "  3) Passwordless sudo: agents can run ANY command as root without asking you"
  ask "Choose 1, 2 or 3 [$default_sudo]:" "$default_sudo"
  case $REPLY in 1|2|3) sudo_mode=$REPLY ;; *) die "answer 1, 2 or 3." ;; esac
  if [ "$sudo_mode" = 3 ]; then
    ask "Agents connected as '$user' will run root commands without your approval. Type yes to confirm:" ""
    [ "$REPLY" = yes ] || die "cancelled; nothing was changed."
  fi
fi

set_password_hash() { # $1 = account, $2 = crypt hash ('*' = no password, key login only)
  if command -v usermod >/dev/null 2>&1; then usermod -p "$2" "$1"
  elif command -v chpass >/dev/null 2>&1; then chpass -p "$2" "$1"
  elif command -v chpasswd >/dev/null 2>&1; then printf '%s:%s\n' "$1" "$2" | chpasswd -e
  else die "cannot set the password on this system (no usermod, chpass or chpasswd)."
  fi
}

# 3. Create the account ---------------------------------------------------------------------------
if [ "$mode" = 1 ]; then
  shell=/bin/sh; [ -x /bin/bash ] && shell=/bin/bash
  if [ "$OS" = FreeBSD ] && command -v pw >/dev/null 2>&1; then pw useradd "$user" -m -s "$shell"
  elif command -v useradd >/dev/null 2>&1; then useradd -m -s "$shell" "$user"
  elif command -v adduser >/dev/null 2>&1; then adduser -D -s "$shell" "$user"
  else die "cannot create accounts on this system (no useradd, adduser or pw)."
  fi
  # A locked password ("!") can block key logins; "*" means "no password", so only the key works.
  set_password_hash "$user" '*'
  say "Created the account '$user'."
fi

# 4. Password for "sudo with a password" ----------------------------------------------------------
password_note=""
if [ "$sudo_mode" = 2 ]; then
  if [ -n "$HILAIT_PASSWORD_HASH" ]; then
    if [ "$mode" = 1 ] || yes_no "Replace the password of '$user' with the one Hilait generated? Hilait already saved it as this connection's sudo password. [y/N]" n; then
      set_password_hash "$user" "$HILAIT_PASSWORD_HASH"
      password_note="The account's password is the one Hilait generated and saved; nothing to enter."
    else
      password_note="Kept the current password of '$user': enter it in Hilait as this connection's sudo password."
    fi
  elif [ "$HILAIT_HAS_SUDO_PASSWORD" = yes ]; then
    password_note="Hilait already has a sudo password saved for this connection: it must be the password of '$user'."
  else
    password_note="Set a password for '$user' (passwd $user) and enter it in Hilait as this connection's sudo password."
  fi
fi

# 5. Install the key ------------------------------------------------------------------------------
home=$(getent passwd "$user" 2>/dev/null | cut -d: -f6 || true)
[ -n "$home" ] || home=$(awk -F: -v u="$user" '$1 == u { print $6 }' /etc/passwd)
[ -n "$home" ] && [ -d "$home" ] || die "cannot find the home folder of '$user'."
group=$(id -gn "$user")
[ -L "$home/.ssh" ] && die "$home/.ssh is a symbolic link; refusing to change it."
[ -L "$home/.ssh/authorized_keys" ] && die "$home/.ssh/authorized_keys is a symbolic link; refusing to change it."
mkdir -p "$home/.ssh"
chmod 700 "$home/.ssh"
chown "$user:$group" "$home/.ssh"
touch "$home/.ssh/authorized_keys"
if grep -qxF "$HILAIT_KEY" "$home/.ssh/authorized_keys"; then
  say "Hilait's key was already installed for '$user'."
else
  printf '%s\n' "$HILAIT_KEY" >> "$home/.ssh/authorized_keys"
  say "Installed Hilait's key for '$user'."
fi
chmod 600 "$home/.ssh/authorized_keys"
chown "$user:$group" "$home/.ssh/authorized_keys"
command -v restorecon >/dev/null 2>&1 && restorecon -R "$home/.ssh" 2>/dev/null || true

# 6. Sudoers --------------------------------------------------------------------------------------
sudoers_dir=/etc/sudoers.d
[ -d /usr/local/etc/sudoers.d ] && [ ! -d /etc/sudoers.d ] && sudoers_dir=/usr/local/etc/sudoers.d
sudoers_file="$sudoers_dir/hilait-$(printf '%s' "$user" | tr '.' '_')"   # sudo skips file names containing "."
if [ "$sudo_mode" = 1 ]; then
  if [ -f "$sudoers_file" ]; then rm -f "$sudoers_file"; say "Removed the sudo rule Hilait added earlier for '$user'."; fi
  sudo_note="No sudo for '$user'."
else
  command -v sudo >/dev/null 2>&1 || say "Warning: sudo is not installed here. Install it for the rule below to take effect."
  if [ "$sudo_mode" = 2 ]; then rule="$user ALL=(ALL:ALL) ALL"; sudo_note="'$user' can use sudo with its password (approved through Hilait)."
  else rule="$user ALL=(ALL:ALL) NOPASSWD: ALL"; sudo_note="'$user' can use sudo WITHOUT a password."; fi
  mkdir -p "$sudoers_dir"
  tmp=$(mktemp)
  printf '# Added by the Hilait setup script for %s\n%s\n' "$CONNECTION" "$rule" > "$tmp"
  if command -v visudo >/dev/null 2>&1; then
    visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "the sudo rule did not validate; nothing was added."; }
  fi
  chmod 440 "$tmp"
  chown root "$tmp"
  mv "$tmp" "$sudoers_file"
  main=/etc/sudoers; [ -f "$main" ] || main=/usr/local/etc/sudoers
  if [ -f "$main" ] && ! grep -Eq '^[#@]includedir' "$main"; then
    say "Warning: $main does not include $sudoers_dir; add '@includedir $sudoers_dir' with visudo."
  fi
fi

# 7. Check the SSH server -------------------------------------------------------------------------
if command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ]; then
  sshd_bin=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
  config=$("$sshd_bin" -T 2>/dev/null || true)
  printf '%s\n' "$config" | grep -qi '^pubkeyauthentication no' && say "Warning: the SSH server has key logins turned off (PubkeyAuthentication no)."
  if printf '%s\n' "$config" | grep -Eqi '^(allowusers|allowgroups) '; then
    say "Note: the SSH server limits who may log in (AllowUsers/AllowGroups). Make sure '$user' is allowed."
  fi
else
  say "Warning: no OpenSSH server found. Install it (for example openssh-server) so Hilait can connect."
fi

say ""
say "Done."
say "  - $sudo_note"
[ -n "$password_note" ] && say "  - $password_note"
if [ "$user" != "$HILAIT_USER" ]; then
  say "  - In Hilait, change this connection's username from '$HILAIT_USER' to '$user'."
fi
say "  - Now connect to $CONNECTION in Hilait and trust its host key."
"""

_WINDOWS_TEMPLATE = r"""# Hilait key setup for the connection "@@CONNECTION@@" (generated by Hilait @@VERSION@@).
#
# Run it on that Windows machine in PowerShell opened with "Run as administrator":
#   powershell -ExecutionPolicy Bypass -File .\hilait-setup.ps1
# It asks whether to use a new or an existing local account and whether that account becomes an
# administrator, then installs Hilait's public key for Windows OpenSSH. It contains no private key.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

@@VALUES@@
function Ask([string]$Question, [string]$Default) {
  $answer = Read-Host "$Question"
  if ([string]::IsNullOrWhiteSpace($answer)) { return $Default } else { return $answer.Trim() }
}

Write-Host "Hilait key setup for $Connection`n"
$exists = [bool](Get-LocalUser -Name $HilaitUser -ErrorAction SilentlyContinue)
Write-Host "Hilait connects as '$HilaitUser'. Install its key for:"
Write-Host '  1) a new local account (created now)'
Write-Host '  2) an existing account'
$mode = Ask "Choose 1 or 2 [$(if ($exists) { 2 } else { 1 })]" $(if ($exists) { '2' } else { '1' })
if ($mode -notin '1', '2') { throw 'Answer 1 or 2.' }
$user = Ask "Account name [$HilaitUser]" $HilaitUser
if ($user -notmatch '^[A-Za-z0-9._ -]{1,20}$') { throw "'$user' is not a valid account name." }

$admin = Ask "Make '$user' an administrator? Agents could then change anything on this computer. [y/N]" 'n'
$makeAdmin = $admin -match '^(y|yes)$'
if ($makeAdmin) {
  if ((Ask "Type yes to confirm that agents connected as '$user' get full administrator rights" '') -ne 'yes') { throw 'Cancelled; nothing was changed.' }
}

if ($mode -eq '1') {
  if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) { throw "An account named '$user' already exists. Run again and choose 2." }
  # Windows needs a password to create the profile; it is random, never shown and not needed: Hilait logs in with its key.
  $bytes = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  $password = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'aA1!') -AsPlainText -Force
  New-LocalUser -Name $user -Password $password -PasswordNeverExpires -Description 'Hilait agent access' | Out-Null
  Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user -ErrorAction SilentlyContinue   # Users
  # Create the profile folder now (Windows normally does it at first logon) so the key can be placed in it.
  $credential = New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$user", $password)
  try {
    Start-Process -FilePath cmd.exe -ArgumentList '/c', 'exit' -Credential $credential -LoadUserProfile -WindowStyle Hidden -Wait
  } catch {
    Write-Warning "Windows could not prepare the profile of '$user' yet ($($_.Exception.Message))."
  }
  Write-Host "Created the account '$user'."
} elseif (-not (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) -and -not (Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$user" })) {
  throw "There is no account named '$user'. Run again and choose 1 to create it."
}

$administrators = Get-LocalGroup -SID 'S-1-5-32-544'
if ($makeAdmin) { Add-LocalGroupMember -Group $administrators -Member $user -ErrorAction SilentlyContinue }
$isAdmin = [bool](Get-LocalGroupMember -Group $administrators | Where-Object { $_.Name -match "(^|\\)$([regex]::Escape($user))$" })

if ($isAdmin) {
  # Windows OpenSSH reads administrators' keys from this shared file, not from the user's profile.
  $file = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
  New-Item -ItemType Directory -Force -Path (Split-Path $file) | Out-Null
  if (-not (Test-Path $file)) { New-Item -ItemType File -Path $file | Out-Null }
  if (-not (Select-String -Path $file -SimpleMatch $HilaitKey -Quiet)) { Add-Content -Path $file -Value $HilaitKey -Encoding ascii }
  icacls.exe $file /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
} else {
  $profileDir = (Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$user" } | Select-Object -First 1).LocalPath
  if (-not $profileDir) { throw "Cannot find the profile folder of '$user'. Log in as '$user' once, then run this script again." }
  $sshDir = Join-Path $profileDir '.ssh'
  New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
  $file = Join-Path $sshDir 'authorized_keys'
  if (-not (Test-Path $file)) { New-Item -ItemType File -Path $file | Out-Null }
  if (-not (Select-String -Path $file -SimpleMatch $HilaitKey -Quiet)) { Add-Content -Path $file -Value $HilaitKey -Encoding ascii }
  icacls.exe $file /inheritance:r /grant "$($user):F" /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null
}
Write-Host "Installed Hilait's key for '$user' ($file)."

$sshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
if (-not $sshd) { Write-Warning 'OpenSSH Server is not installed. Add it in Settings > System > Optional features so Hilait can connect.' }
elseif ($sshd.Status -ne 'Running') { Write-Warning 'The OpenSSH Server (sshd) service is not running. Start it so Hilait can connect.' }

Write-Host "`nDone."
Write-Host $(if ($isAdmin) { "  - '$user' is an administrator." } else { "  - '$user' is a standard account." })
if ($user -ne $HilaitUser) { Write-Host "  - In Hilait, change this connection's username from '$HilaitUser' to '$user'." }
Write-Host "  - Now connect to $Connection in Hilait and trust its host key."
"""
