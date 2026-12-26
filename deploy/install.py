"""Hilait installer: asks how Hilait should run, installs it, and shows the setup link.

Started by install.sh or install.ps1 with Python 3.11 or newer; standard library only.
Two layouts:

* Linux service: system account "hilait", program in /opt/hilait-venv (owned by root),
  data in /var/lib/hilait, unit from deploy/hilait.service. Needs root, through sudo.
* Everything else, for the current user: program in APP_DIR and a "hilait" command.
  On macOS and Windows it can also start by itself when that user signs in.

Hilait opens on all the owner's devices, through Tailscale or their own domain. `tailscale serve` gives the
computer an HTTPS name that only their devices can open, and Hilait itself still listens only locally.

Running it again updates the program and keeps settings and data.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import webbrowser
from pathlib import Path

REPO = "https://github.com/hilait-dev/hilait"
BASE = os.environ.get("HILAIT_BASE", "https://raw.githubusercontent.com/hilait-dev/hilait/main")
WINDOWS, MACOS, LINUX = os.name == "nt", sys.platform == "darwin", sys.platform.startswith("linux")
HOME = Path.home()
APP_DIR = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Hilait" if WINDOWS else HOME / ".local" / "lib" / "hilait"
COMMAND = APP_DIR / "bin" / "hilait.cmd" if WINDOWS else HOME / ".local" / "bin" / "hilait"
MARK = "Written by the Hilait installer"
# Linux service
VENV, UNIT, DATA, ACCOUNT = Path("/opt/hilait-venv"), Path("/etc/systemd/system/hilait.service"), Path("/var/lib/hilait"), "hilait"
# Background start for one user
AGENT = "dev.hilait.hilait"
PLIST = HOME / "Library" / "LaunchAgents" / f"{AGENT}.plist"
LOG = HOME / "Library" / "Logs" / "Hilait.log" if MACOS else APP_DIR / "hilait.log"
RESTART_QUESTION = "Restart it? Open sessions close, and you get a new setup link if you have no passkey yet."
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


class Stop(Exception):
    """Ends the installation with a message for the user."""


# -- questions ------------------------------------------------------------------
class Ask:
    def __init__(self, yes: bool) -> None:
        self.yes = yes

    def _line(self, prompt: str) -> str:
        try:
            return input(prompt).strip()
        except EOFError:
            raise Stop("There is no terminal to ask you anything. Add --yes, and see --help for the answers you can give.")

    def confirm(self, question: str, default: bool = True) -> bool:
        if self.yes:
            return default
        while True:
            answer = self._line(f"{question} [{'Y/n' if default else 'y/N'}] ").lower()
            if answer in {"", "y", "yes", "n", "no"}:
                return default if not answer else answer[0] == "y"

    def choose(self, question: str, options: list[tuple[str, str]], default: str) -> str:
        if self.yes:
            return default
        print(f"\n{question}")
        for number, (_, text) in enumerate(options, 1):
            print(f"  {number}) {text}")
        preset = [key for key, _ in options].index(default) + 1
        while True:
            answer = self._line(f"Choose [{preset}]: ") or str(preset)
            if answer.isdecimal() and 1 <= int(answer) <= len(options):
                return options[int(answer) - 1][0]

    def text(self, question: str, check, default: str = "") -> str:
        """Ask until ``check`` returns a value; it raises ValueError with the reason otherwise."""
        while True:
            answer = default if self.yes else self._line(f"{question}{f' [{default}]' if default else ''}: ") or default
            try:
                return check(answer)
            except ValueError as exc:
                if self.yes:
                    raise Stop(str(exc))
                print(f"  {exc}")


def check_domain(value: str) -> str:
    name = re.sub(r"^https://", "", value.strip().lower()).rstrip("/")
    if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]", name):
        raise ValueError("Enter a domain name such as hilait.example.com. Passkeys do not work with an IP address.")
    return name


def port_free(port: int) -> bool:
    for host in ("127.0.0.1", "0.0.0.0"):
        with socket.socket() as probe:
            if not WINDOWS:  # there, this option would allow sharing a port that is in use
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind((host, port))
            except OSError:
                return False
    return True


def check_port(value: str) -> int:
    if not str(value).isdecimal() or not 1024 <= int(value) <= 65535:
        raise ValueError("Enter a number from 1024 to 65535.")
    if not port_free(int(value)):
        raise ValueError(f"Port {value} is already in use on this computer. Choose another one.")
    return int(value)


# -- running things ---------------------------------------------------------------
def run(command: list, what: str = "", root: bool = False, check: bool = True) -> str:
    """Run a command quietly. ``what`` is shown as a step; the output only appears if it fails."""
    command = [str(part) for part in command]
    if root and os.geteuid() != 0:
        command = ["sudo", *command]
    if what:
        print(f"  {what} ...", end="", flush=True)
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if check and result.returncode:
        raise Stop(f"{' failed.' if what else ''}\n{result.stdout.strip()[-3000:]}\n\nThe command was: {shlex.join(command)}")
    if what:
        print(" done", flush=True)
    return result.stdout


def fetch(path: str) -> str:
    local = Path(__file__).resolve().parent.parent / path  # started from a copy of the repository
    if "HILAIT_BASE" not in os.environ and local.is_file():
        return local.read_text(encoding="utf-8")
    url = f"{BASE}/{path}"
    for wait in (1, 3, 6, 0):  # GitHub is sometimes busy for a moment
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                return response.read().decode("utf-8")
        except OSError as exc:  # Python from python.org has no certificates on macOS until the user adds them
            problem = exc
        result = subprocess.run(["curl", "-fsSL", url], capture_output=True) if shutil.which("curl") else None
        if result and result.returncode == 0:
            return result.stdout.decode("utf-8")
        time.sleep(wait)
    raise Stop(f"Could not download {url}: {problem}")


def latest() -> tuple[str, str]:
    """The newest release and its package. Releases are installed by commit, like in-app updates."""
    for release in json.loads(fetch("releases.json"))["releases"]:
        if re.fullmatch(r"[0-9a-f]{40}", str(release.get("commit", ""))):
            return release["version"], f"{REPO}/archive/{release['commit']}.zip"
    raise Stop("No Hilait release was found.")


def newer_or_same(old: str, version: str) -> bool:
    if not re.fullmatch(r"[\d.]+", old) or not re.fullmatch(r"[\d.]+", version):
        return False
    return [int(part) for part in old.split(".")] >= [int(part) for part in version.split(".")]


def venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if WINDOWS else "bin/python")


def installed(python: Path) -> str:
    result = subprocess.run([str(python), "-c", "import importlib.metadata as m; print(m.version('hilait'))"],
                            capture_output=True, text=True) if python.exists() else None
    return result.stdout.strip() if result and result.returncode == 0 else ""


def wait_until_up(port: int, log) -> None:
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # only asks whether it answers
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    print("  Starting Hilait ...", end="", flush=True)
    for _ in range(60):
        for scheme in ("http", "https"):
            try:
                opener.open(f"{scheme}://127.0.0.1:{port}/health", timeout=2).close()
                print(" done", flush=True)
                return
            except (OSError, ValueError):
                pass
        time.sleep(1)
    raise Stop(f" failed.\n{log()[-3000:]}")


def show_link(log, address: str, where: str, port: int, desktop: bool) -> None:
    token = None
    for _ in range(10):
        found = re.findall(r"#setup=([\w-]+)", log())
        if found:
            token = found[-1]
            break
        time.sleep(0.5)
    print("\nHilait is running.")
    if token is None:
        print(f"It is already set up. Sign in at {address}\n")
        return
    where = "tunnel" if where == "local" and "SSH_CONNECTION" in os.environ else where
    if where == "tunnel":
        host = (os.environ.get("SSH_CONNECTION", "").split() + [""] * 3)[2] or socket.gethostname()
        user = os.environ.get("SUDO_USER") or os.environ.get("USER") or "you"
        print(f"\nOn your own computer, open the tunnel first, and keep it open:\n\n  ssh -L {port}:localhost:{port} {user}@{host}")
    if where == "domain":
        print(f"\nPoint your reverse proxy for {address} to port {port} of this computer first.")
    link = f"{address}/#setup={token}"
    print(f"\n{'Then open' if where in ('tunnel', 'domain') else 'Open'} this link{' on a device in your Tailscale network' if where == 'tailscale' else ''} to create your passkey. It works once, for 15 minutes. Do not share it.\n\n  {link}\n")
    if where == "tailscale":
        print(f"On your phone, install the Tailscale app and sign in to the same account. Then {address} opens there too.\n"
              'To sign in on it, add a passkey for it in Settings, Passkeys, "Add from another device or address".\n')
    if where == "again":
        print(f"If you use your own domain, put it in front instead:\n\n  https://<your domain>/#setup={token}\n")
    print("For a new link, run the installer again.\n")
    if where in ("local", "tailscale") and desktop:
        webbrowser.open(link)


# -- Tailscale -----------------------------------------------------------------------
def tailscale() -> str:
    """The Tailscale command, or an empty string."""
    found = shutil.which("tailscale")
    places = ["/Applications/Tailscale.app/Contents/MacOS/Tailscale"] if MACOS else [
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Tailscale", "tailscale.exe")] if WINDOWS else []
    return found or next((place for place in places if os.path.isfile(place)), "")


def tailscale_run(*arguments: str) -> int:
    """Change something in Tailscale, and let the user see its messages and links."""
    return subprocess.run(tailscale_command(*arguments)).returncode


def tailscale_json(*arguments: str) -> dict:
    command = tailscale()
    if not command:
        return {}
    try:
        result = subprocess.run([command, *arguments, "--json"], capture_output=True, text=True, timeout=30)
        return json.loads(result.stdout) or {}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}


def tailscale_command(*arguments: str) -> list[str]:
    """Changing Tailscale's settings needs an administrator on Linux."""
    return (["sudo"] if LINUX and os.geteuid() != 0 else []) + [tailscale(), *arguments]


def tailscale_name() -> str:
    """This computer's Tailscale name, once it is signed in."""
    status = tailscale_json("status")
    name = str((status.get("Self") or {}).get("DNSName") or "").rstrip(".").lower()
    return name if status.get("BackendState") == "Running" and "." in name else ""


def tailscale_shares() -> dict[int, str]:
    """HTTPS ports that `tailscale serve` already uses, and what each one opens."""
    config = tailscale_json("serve", "status")
    shares = {int(port): "" for port in config.get("TCP") or {}}
    for name, web in (config.get("Web") or {}).items():
        shares[int(name.rsplit(":", 1)[1])] = str(((web.get("Handlers") or {}).get("/") or {}).get("Proxy") or "")
    return shares


def tailscale_address(name: str, https: int) -> str:
    return f"https://{name}" + ("" if https == 443 else f":{https}")


def shared_with_tailscale(port: int) -> tuple[int, str] | None:
    """The Tailscale port and address that open Hilait on ``port``, if there are any."""
    for https, target in tailscale_shares().items():
        if target in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
            name = tailscale_name()
            return (https, tailscale_address(name, https)) if name else None
    return None


def connect_tailscale(ask: Ask) -> str:
    """Make sure Tailscale is installed and signed in, and return this computer's name."""
    if not tailscale():
        if LINUX:
            print("\nTailscale is not on this computer yet.")
            if not ask.confirm("Install it now, with the script from tailscale.com?"):
                raise Stop("Install Tailscale from https://tailscale.com/download and run this again.")
            if subprocess.run(["sh", "-c", "curl -fsSL https://tailscale.com/install.sh | sh"]).returncode or not tailscale():
                raise Stop("Tailscale was not installed. Get it from https://tailscale.com/download and run this again.")
        else:
            page = "https://tailscale.com/download"
            if ask.yes:
                raise Stop(f"Install Tailscale from {page}, sign in, and run this again.")
            print(f"\nTailscale is not on this computer yet. Get it from {page}, and sign in.")
            webbrowser.open(page)
            while not tailscale():
                if not ask.confirm("Is it installed?"):
                    raise Stop("Nothing was changed.")
    name = tailscale_name()
    if not name:
        if ask.yes:
            raise Stop("Tailscale is not signed in on this computer. Run: tailscale up")
        print("\nSign in to Tailscale. It shows a link to open in your browser.\n", flush=True)
        tailscale_run("up")
        name = tailscale_name()
    if not name:
        raise Stop("This computer has no Tailscale name yet. Sign in to Tailscale, turn on MagicDNS at "
                   "https://login.tailscale.com/admin/dns, and run this again.")
    return name


def choose_tailscale_port(port: int) -> int:
    shares = tailscale_shares()
    for https, target in shares.items():
        if target == f"http://127.0.0.1:{port}":
            return https
    # Never replace something that this computer already shares.
    return next(https for https in (443, *range(8443, 9000)) if https not in shares and https != port)


def share_with_tailscale(ask: Ask, port: int, https: int, address: str) -> None:
    """Give Hilait its Tailscale address. Its port stays closed; Tailscale passes requests on from this computer."""
    target = f"http://127.0.0.1:{port}"
    command = ["serve", "--bg", f"--https={https}", target]
    print("\nGiving Hilait its Tailscale address. If Tailscale asks you to turn on HTTPS, open its link and accept.\n", flush=True)
    tailscale_run(*command)
    while tailscale_shares().get(https) != target:  # the first time, Tailscale may only show a link and end
        print("\nTailscale has not turned it on yet. HTTPS and MagicDNS must be on at https://login.tailscale.com/admin/dns"
              + (".\nIf it says access denied, run this installer in a terminal opened as administrator." if WINDOWS else "."))
        if ask.yes or not ask.confirm("Try again?"):
            raise Stop("Hilait is installed, but your other devices cannot open it yet. "
                       f"To finish, run this:\n\n  {shlex.join(tailscale_command(*command))}\n\nThen run the installer again.")
        tailscale_run(*command)
    print("\n  Getting the certificate, this can take a minute ...", end="", flush=True)
    for _ in range(20):
        try:
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"{address}/health", timeout=10).close()
            print(" done", flush=True)
            return
        except (OSError, ValueError):
            time.sleep(3)
    print(" not ready yet. The first visit may take a moment.", flush=True)


def add_tailscale(ask: Ask, port: int) -> str:
    """For a Hilait that is already installed."""
    name = connect_tailscale(ask)
    https = choose_tailscale_port(port)
    address = tailscale_address(name, https)
    print(f"\nHilait will also open at {address}, only on devices in your Tailscale network. "
          "Like every certificate, this name is listed publicly.")
    if not ask.confirm("Turn it on?"):
        raise Stop("Nothing was changed.")
    share_with_tailscale(ask, port, https, address)
    print(f"\nHilait also opens at {address}\n\nA passkey works only at the address where you create it. To add one for this address, sign in "
          f"where you do now, open Settings, Passkeys, choose \"Add from another device or address\", and enter {address}")
    return address


# -- Linux service -------------------------------------------------------------------
def has_systemd() -> bool:
    return LINUX and Path("/run/systemd/system").is_dir()


def service_python() -> str:
    """The service cannot read home folders, so a Python from pyenv, uv or conda there does not work."""
    def reachable(prefix: str) -> bool:
        return not str(Path(prefix).resolve()).startswith(("/home/", "/root/"))
    if reachable(sys.base_prefix):
        return sys.executable
    test = "import sys, venv, ensurepip; print(sys.base_prefix); sys.exit(sys.version_info < (3, 11))"
    for name in ("python3.14", "python3.13", "python3.12", "python3.11", "python3"):
        found = shutil.which(name, path="/usr/local/bin:/usr/bin")
        result = subprocess.run([found, "-c", test], capture_output=True, text=True) if found else None
        if result and result.returncode == 0 and reachable(result.stdout.strip()):
            return found
    raise Stop(f"The service cannot use {sys.executable}, because it is in a home folder. "
               "Install Python 3.11 or newer for the whole system, and run this again.")


def unit_text(template: str, port: int, lan: bool) -> str:
    start = f"ExecStart={VENV.as_posix()}/bin/hilait serve{' --lan' if lan else ''} --port {port}"
    text, count = re.subn(r"(?m)^ExecStart=.*$", lambda _: start, template)
    if count != 1:
        raise Stop("The service file is not what the installer expected.")
    return text


def pip_install(python: Path, source: str, version: str, root: bool = False) -> None:
    # An administrator's umask may be private, and the service has to read these files.
    run(["sh", "-c", 'umask 022; exec "$@"', "sh", python, "-m", "pip", "install", "--disable-pip-version-check",
         "--no-input", "--upgrade", source] if not WINDOWS else
        [python, "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "--upgrade", source],
        f"Installing Hilait {version}, this can take a minute", root=root)


def journal(since: float = 0):
    return lambda: run(["journalctl", "-u", "hilait", "-o", "cat", "--no-pager", "-n", "200", f"--since=@{int(since)}"], root=True, check=False)


def install_service(plan, ask: Ask, source: str, version: str) -> None:
    if os.geteuid() != 0:
        if not shutil.which("sudo"):
            raise Stop("Setting up the service needs an administrator. Run the installer again as root.")
        print("\nSetting up the service needs an administrator, so sudo may ask for your password.")
        if subprocess.run(["sudo", "true"]).returncode:
            raise Stop("sudo did not work, so nothing was changed.")
    python, unit = service_python(), unit_text(fetch("deploy/hilait.service"), plan.port, plan.lan)
    print()
    if subprocess.run(["id", ACCOUNT], capture_output=True).returncode:
        nologin = shutil.which("nologin", path="/usr/sbin:/sbin") or "/bin/false"
        run(["useradd", "--system", "--user-group", "--home-dir", DATA, "--shell", nologin, ACCOUNT],
            f'Creating the account "{ACCOUNT}", which nobody can log in to', root=True)
    run(["sh", "-c", 'umask 022; exec "$@"', "sh", python, "-m", "venv", VENV], f"Creating {VENV}", root=True)
    pip_install(venv_python(VENV), source, version, root=True)
    with tempfile.NamedTemporaryFile("w", suffix=".service", delete=False) as handle:
        handle.write(unit)
    try:
        run(["install", "-m", "644", "-o", "root", "-g", "root", handle.name, UNIT], f"Writing {UNIT}", root=True)
    finally:
        os.unlink(handle.name)
    since = time.time()
    run(["systemctl", "daemon-reload"], root=True)
    run(["systemctl", "enable", "hilait"], "Turning on the service", root=True)
    if plan.updates:  # before the start: it adds a permission that only counts after a restart
        run([VENV / "bin" / "hilait", "updater", "install"], "Allowing updates from the browser", root=True)
    run(["systemctl", "restart", "hilait"], root=True)
    wait_until_up(plan.port, journal(since))
    if plan.where == "tailscale":
        share_with_tailscale(ask, plan.port, plan.tailscale_port, plan.address)
    show_link(journal(since), plan.address, plan.where, plan.port, bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")))
    print("Status: systemctl status hilait\nLog:    sudo journalctl -u hilait")


def update_service(ask: Ask, source: str, version: str, use_tailscale: bool) -> None:
    unit = UNIT.read_text(encoding="utf-8")
    found = re.search(r"(?m)^ExecStart=(\S+)/bin/hilait serve(.*)$", unit)
    if not found:
        raise Stop(f"{UNIT} exists, but it does not start Hilait the usual way. Nothing was changed.")
    python, old = venv_python(Path(found[1])), installed(venv_python(Path(found[1])))
    port = re.search(r"--port[ =](\d+)", found[2])
    port = int(port[1]) if port else 8765
    if use_tailscale:
        if "--lan" in found[2]:
            raise Stop("This Hilait uses --lan, for a reverse proxy. Remove that option from its service first.")
        add_tailscale(ask, port)
        return
    shared = shared_with_tailscale(port)
    print(f"\nHilait {old or '(unknown version)'} is already installed as a service.")
    if newer_or_same(old, version):
        print("That is the newest version.")
        if ask.confirm(RESTART_QUESTION, False):
            since = time.time()
            run(["systemctl", "restart", "hilait"], root=True)
            wait_until_up(port, journal(since))
            show_link(journal(since), shared[1] if shared else f"http://localhost:{port}", "tailscale" if shared else "again", port, False)
        return
    print("Updating keeps your settings and data. Open sessions close, and Hilait is locked until you sign in again.")
    if not ask.confirm(f"Update it to {version}?"):
        raise Stop("Nothing was changed.")
    pip_install(python, source, version, root=True)
    since = time.time()
    run(["systemctl", "restart", "hilait"], root=True)
    wait_until_up(port, journal(since))
    print("\nHilait is running. Sign in to unlock it.")


# -- for the current user --------------------------------------------------------------
def write_command(port: int, background: bool, address: str = "") -> None:
    """The "hilait" command. Without options it starts Hilait, or opens it when it runs in the background."""
    address = address or f"http://localhost:{port}"
    program, python = venv_python(APP_DIR / "venv").with_name("hilait.exe" if WINDOWS else "hilait"), venv_python(APP_DIR / "venv")
    COMMAND.parent.mkdir(parents=True, exist_ok=True)
    if (COMMAND.exists() or COMMAND.is_symlink()) and (COMMAND.is_symlink() or MARK not in COMMAND.read_text(encoding="utf-8", errors="replace")):
        print(f"  {COMMAND} already exists and is not from this installer, so it stays. Start Hilait with {program}")
        return
    if WINDOWS:
        start = f'"{python}" -m webbrowser "{address}"' if background else f'"{program}" serve --open --port {port}'
        COMMAND.write_text(f'@echo off\r\nrem {MARK}\r\nif "%~1"=="" ({start}) else ("{program}" %*)\r\n', encoding="utf-8", newline="")
        return
    q = shlex.quote
    start = f"exec {q(str(python))} -m webbrowser {address}" if background else f"set -- serve --open --port {port}"
    COMMAND.write_text(f'#!/bin/sh\n# {MARK}\n[ $# -gt 0 ] || {start}\nexec {q(str(program))} "$@"\n', encoding="utf-8")
    COMMAND.chmod(0o755)


def add_to_path(ask: Ask) -> bool:
    """Make the command available in new terminals. Returns whether it works in this one."""
    folder = str(COMMAND.parent)
    if folder in os.environ.get("PATH", "").split(os.pathsep):
        return True
    if WINDOWS:
        import winreg
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
            try:
                value, kind = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                value, kind = "", winreg.REG_EXPAND_SZ
            if folder.lower() not in value.lower().split(";"):
                winreg.SetValueEx(key, "Path", 0, kind, f"{value.rstrip(';')};{folder}".lstrip(";"))
        import ctypes  # tell Windows, so that new terminals see it without signing in again
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 2, 5000, ctypes.byref(ctypes.c_ulong()))
        return False
    shell = Path(os.environ.get("SHELL", "")).name
    startup = HOME / {"zsh": ".zshrc", "bash": ".bash_profile" if MACOS else ".bashrc"}.get(shell, ".profile")
    line = 'export PATH="$HOME/.local/bin:$PATH"'
    if startup.exists() and line in startup.read_text(encoding="utf-8", errors="replace"):
        return False
    if ask.confirm(f'\nTo use the "hilait" command, {folder} must be in your PATH. Add it in {startup}?'):
        with startup.open("a", encoding="utf-8") as handle:
            handle.write(f"\n# {MARK}\n{line}\n")
    return False


def background_log() -> str:
    try:
        return LOG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def stop_background() -> None:
    if MACOS:
        run(["launchctl", "bootout", f"gui/{os.getuid()}/{AGENT}"], check=False)
    elif WINDOWS:
        try:
            pid = int((APP_DIR / "hilait.pid").read_text())
        except (OSError, ValueError):
            return
        if "pythonw.exe" in run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV"], check=False).lower():
            run(["taskkill", "/T", "/F", "/PID", pid], check=False)
        (APP_DIR / "hilait.pid").unlink(missing_ok=True)


def start_background(port: int) -> None:
    program = venv_python(APP_DIR / "venv")
    stop_background()
    LOG.parent.mkdir(parents=True, exist_ok=True)
    LOG.unlink(missing_ok=True)
    LOG.touch(mode=0o600)  # it holds the setup link
    if MACOS:
        PLIST.parent.mkdir(parents=True, exist_ok=True)
        PLIST.write_bytes(plistlib.dumps({
            "Label": AGENT, "ProgramArguments": [str(program.with_name("hilait")), "serve", "--port", str(port)],
            "RunAtLoad": True, "KeepAlive": {"SuccessfulExit": False}, "Umask": 0o077,
            "StandardOutPath": str(LOG), "StandardErrorPath": str(LOG)}))
        for _ in range(10):  # the old one may still be shutting down
            result = subprocess.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(PLIST)], capture_output=True, text=True)
            if result.returncode == 0:
                break
            time.sleep(1)
        else:
            raise Stop(f"macOS did not start Hilait: {result.stderr.strip()}\nIt will start the next time you sign in on this Mac.")
    else:
        launcher = APP_DIR / "background.pyw"  # pythonw has no console, so the output goes to a file
        launcher.write_text(f'''"""{MARK}. Runs Hilait without a window."""
import os, sys
from pathlib import Path
Path({str(APP_DIR / "hilait.pid")!r}).write_text(str(os.getpid()))
sys.stdout = sys.stderr = open({str(LOG)!r}, "w", buffering=1, encoding="utf-8")
sys.argv = ["hilait", "serve", "--port", "{port}"]
from hilait.cli import main
main()
''', encoding="utf-8")
        import winreg
        command = [str(program.with_name("pythonw.exe")), str(launcher)]
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, "Hilait", 0, winreg.REG_SZ, subprocess.list2cmdline(command))
        subprocess.Popen(command, cwd=APP_DIR, close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=0x00000008 | 0x00000200)  # detached, own group
    wait_until_up(port, background_log)


def install_user(plan, ask: Ask, source: str, version: str) -> None:
    print()
    APP_DIR.mkdir(parents=True, exist_ok=True)
    run([sys.executable, "-m", "venv", APP_DIR / "venv"], f"Creating {APP_DIR}")
    pip_install(venv_python(APP_DIR / "venv"), source, version)
    write_command(plan.port, plan.service, plan.address if plan.where == "tailscale" else "")
    (APP_DIR / "install.json").write_text(json.dumps({"port": plan.port, "background": plan.service, "address": plan.address, "where": plan.where}), encoding="utf-8")
    if plan.service:
        start_background(plan.port)
        add_to_path(ask)
        if plan.where == "tailscale":
            share_with_tailscale(ask, plan.port, plan.tailscale_port, plan.address)
        show_link(background_log, plan.address, plan.where, plan.port, True)
        print(f"Log: {LOG}")
        return
    now = add_to_path(ask)
    print(f"\nHilait {version} is installed. To start it, type:\n\n  hilait\n")
    if not now:
        print("Open a new terminal for that, so that it finds the command.\n")
    if plan.start if plan.start is not None else ask.confirm("Start it now?"):
        print("\nYour browser opens the setup page. Hilait runs while this window is open. Press Control C to stop it.\n")
        try:
            subprocess.run([str(venv_python(APP_DIR / "venv").with_name("hilait.exe" if WINDOWS else "hilait")),
                            "serve", "--open", "--port", str(plan.port)])
        except KeyboardInterrupt:
            pass
        print("\nHilait has stopped. To start it again, type: hilait")


def restore_share(ask: Ask, settings: dict) -> None:
    """Finish an installation in which Tailscale did not turn HTTPS on."""
    if settings.get("where") == "tailscale" and not shared_with_tailscale(settings["port"]):
        connect_tailscale(ask)
        https = int((re.search(r":(\d+)$", settings["address"]) or [0, 443])[1])
        if tailscale_shares().get(https) is None:
            share_with_tailscale(ask, settings["port"], https, settings["address"])


def use_address(ask: Ask, settings: dict) -> None:
    """Add Tailscale to this user's Hilait, and let the "hilait" command open that address."""
    settings.update(address=add_tailscale(ask, settings["port"]), where="tailscale")
    (APP_DIR / "install.json").write_text(json.dumps(settings), encoding="utf-8")
    write_command(settings["port"], True, settings["address"])


def update_user(ask: Ask, source: str, version: str, use_tailscale: bool) -> None:
    settings, python = json.loads((APP_DIR / "install.json").read_text(encoding="utf-8")), venv_python(APP_DIR / "venv")
    old = installed(python)
    print(f"\nHilait {old} is already installed.")
    if use_tailscale:
        if not settings["background"]:
            raise Stop("This Hilait runs only when you start it, so your phone could not count on it. "
                       "Remove it with --uninstall, which keeps your data, and choose Always when you install it again.")
        use_address(ask, settings)
        return
    if newer_or_same(old, version):
        print("That is the newest version.")
        restore_share(ask, settings)
        if (settings["background"] and settings.get("where", "local") == "local" and not ask.yes and not shared_with_tailscale(settings["port"])
                and ask.confirm("It opens only on this computer. Open it on your phone and other devices too, with Tailscale?")):
            use_address(ask, settings)
            return
        if settings["background"] and ask.confirm(RESTART_QUESTION, False):
            start_background(settings["port"])
            show_link(background_log, settings.get("address") or f"http://localhost:{settings['port']}", settings.get("where", "local"), settings["port"], True)
        return
    print("Updating keeps your settings and data." + (" Open sessions close, and Hilait is locked until you sign in again."
                                                      if settings["background"] else " Stop Hilait first if it is running."))
    if not ask.confirm(f"Update it to {version}?"):
        raise Stop("Nothing was changed.")
    if settings["background"]:
        stop_background()
    pip_install(python, source, version)
    if settings["background"]:
        start_background(settings["port"])
    print(f"\nHilait {version} is installed.")


# -- removing it ----------------------------------------------------------------------
def unshare(port: int) -> None:
    for https, target in tailscale_shares().items():
        if target == f"http://127.0.0.1:{port}":
            print("  Removing the Tailscale address ...", flush=True)
            tailscale_run("serve", f"--https={https}", "off")


def uninstall(ask: Ask) -> None:
    service, user = UNIT.exists() if LINUX else False, (APP_DIR / "install.json").exists()
    if not service and not user:
        raise Stop("This installer has not installed Hilait here.")
    if not ask.confirm("Remove Hilait? Your data stays."):
        raise Stop("Nothing was changed.")
    if service:
        found = re.search(r"(?m)^ExecStart=.*--port[ =](\d+)", UNIT.read_text(encoding="utf-8"))
        unshare(int(found[1]) if found else 8765)
        if Path("/etc/hilait/updater.json").exists():
            run([VENV / "bin" / "hilait", "updater", "uninstall"], "Removing browser updates", root=True, check=False)
        run(["systemctl", "disable", "--now", "hilait"], "Stopping the service", root=True, check=False)
        run(["rm", "-rf", UNIT, f"{UNIT}.d", VENV], "Removing the program", root=True)
        run(["systemctl", "daemon-reload"], root=True)
        print(f'\nYour data is still in {DATA}, and the account "{ACCOUNT}" still owns it.')
    if user:
        unshare(json.loads((APP_DIR / "install.json").read_text(encoding="utf-8"))["port"])
        stop_background()
        PLIST.unlink(missing_ok=True)
        if WINDOWS:
            import winreg
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_WRITE) as key:
                try:
                    winreg.DeleteValue(key, "Hilait")
                except FileNotFoundError:
                    pass
        elif COMMAND.is_file() and MARK in COMMAND.read_text(encoding="utf-8", errors="replace"):
            COMMAND.unlink()
        shutil.rmtree(APP_DIR)
        data = {True: APP_DIR.parent.parent / "Hilait"}.get(WINDOWS) or (HOME / ("Library/Application Support" if MACOS else ".local/share") / "Hilait")
        print(f"\nHilait is removed. Your data is still in {data}")


# -- main ------------------------------------------------------------------------------
def parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="install", description="Install Hilait. Without options, it asks.")
    parser.add_argument("--yes", action="store_true", help="do not ask; use the answers below and the defaults")
    parser.add_argument("--service", action=argparse.BooleanOptionalAction, help="run in the background and start by itself (default); "
                        "--no-service: only when you start it, and only on this computer")
    parser.add_argument("--domain", help="open it at your own domain, through a reverse proxy")
    parser.add_argument("--localhost", action="store_true", help="only on this computer, or through an SSH tunnel; phones cannot open it")
    parser.add_argument("--tailscale", action="store_true", help="open it on all your devices with Tailscale; also adds it to an installed Hilait")
    parser.add_argument("--lan", action="store_true", help="the reverse proxy for that domain runs on another computer")
    parser.add_argument("--port", help="default: 8765")
    parser.add_argument("--updates", action=argparse.BooleanOptionalAction, help="allow updates from the browser (Linux service)")
    parser.add_argument("--start", action=argparse.BooleanOptionalAction, help="start it when the installation is done")
    parser.add_argument("--source", help="install this package instead of the newest release")
    parser.add_argument("--uninstall", action="store_true", help="remove the program and keep the data")
    return parser.parse_args(argv)


def questions(plan, ask: Ask) -> None:
    """Fill in what the options did not say. There are two ways to open Hilait, because everything works with both,
    the phone included: Tailscale, or the owner's domain. Plain localhost stays as an option, for tests and tunnels."""
    if sum(map(bool, (plan.tailscale, plan.domain, plan.localhost))) > 1:
        raise Stop("Choose one of --tailscale, --domain and --localhost.")
    if plan.service is False and (plan.tailscale or plan.domain):
        raise Stop("Your other devices need a Hilait that always runs. Leave out --no-service.")
    if plan.service is None:
        plan.service = True
    if plan.service and not (has_systemd() or MACOS or WINDOWS):
        raise Stop("This system does not use systemd, so Hilait cannot run in the background here. "
                   "To run it by hand, only for this computer, add --no-service.")
    plan.where, name = "domain" if plan.domain else "tailscale" if plan.tailscale else "local", ""
    if plan.service and not (plan.domain or plan.tailscale or plan.localhost):
        if ask.yes:
            raise Stop("How will you open Hilait? Add --tailscale, --domain or --localhost.")
        plan.where = ask.choose("How will you open Hilait, on this computer, your phone and your other devices?", [
            ("tailscale", "With Tailscale: a private network of your own devices. Free for personal use"),
            ("domain", "At my own domain, with a reverse proxy and a trusted certificate")], "tailscale")
    if plan.where == "tailscale":
        name = connect_tailscale(ask)
    if plan.where == "domain":
        plan.domain = check_domain(plan.domain) if plan.domain else ask.text("Your domain, for example hilait.example.com", check_domain)
        if has_systemd() and not plan.lan:
            plan.lan = not ask.confirm("Does the reverse proxy run on this computer?")
    elif plan.lan:
        raise Stop("--lan is only for a reverse proxy on another computer, with --domain.")
    free = next((port for port in range(8765, 8800) if port_free(port)), 8765)
    if plan.port:
        plan.port = check_port(plan.port)
    elif plan.where == "tailscale":  # nobody types this port, so it is not worth a question
        plan.port = check_port(str(free))
    else:
        if free != 8765:
            print("\nPort 8765 is already in use on this computer.")
        print() if not ask.yes else None
        plan.port = ask.text("Port", check_port, str(free))
    plan.address = f"https://{plan.domain}" if plan.domain else f"http://localhost:{plan.port}"
    if plan.where == "tailscale":
        plan.tailscale_port = choose_tailscale_port(plan.port)
        plan.address = tailscale_address(name, plan.tailscale_port)
        print(f"\nHilait will open at {plan.address}, only on devices in your Tailscale network.\n"
              "Your passkeys will belong to this name. Like the name in every certificate, it is listed publicly.\n")
    if plan.service and has_systemd() and plan.updates is None:
        plan.updates = ask.confirm("Allow updates from the browser? A small helper then installs them as root, after you confirm with your passkey.")


def main(argv: list[str] | None = None) -> int:
    plan = parse(sys.argv[1:] if argv is None else argv)
    ask = Ask(plan.yes)
    try:
        if plan.uninstall:
            uninstall(ask)
            return 0
        version, source = latest() if not plan.source else ("from " + plan.source, plan.source)
        if LINUX and UNIT.exists():
            update_service(ask, source, version, plan.tailscale)
            return 0
        if (APP_DIR / "install.json").exists():
            update_user(ask, source, version, plan.tailscale)
            return 0
        questions(plan, ask)
        print(f"\nHilait {version} will run {'only when you start it' if not plan.service else 'as a service' if LINUX else 'in the background'}, at {plan.address}"
              + (", and your network can reach its port" if plan.lan else ""))
        if not ask.confirm("Install it now?"):
            raise Stop("Nothing was changed.")
        if plan.service and has_systemd():
            install_service(plan, ask, source, version)
        else:
            install_user(plan, ask, source, version)
        return 0
    except Stop as exc:
        print(f"\n{exc}" if not str(exc).startswith(" ") else str(exc), file=sys.stderr)
        return 1
    except ValueError as exc:  # an answer given as an option
        print(f"\n{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n\nStopped. Run the installer again to finish.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
