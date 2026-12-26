"""Hilait installer: asks how Hilait should run, installs it, and shows the setup link.

Started by install.sh or install.ps1 with Python 3.11 or newer; standard library only.
Two layouts:

* Linux service: system account "hilait", program in /opt/hilait-venv (owned by root),
  data in /var/lib/hilait, unit from deploy/hilait.service. Needs root, through sudo.
* Everything else, for the current user: program in APP_DIR and a "hilait" command.
  On macOS and Windows it can also start by itself when that user signs in.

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


def show_link(log, address: str, where: str, port: int, desktop: bool, restart: str) -> None:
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
    if where == "tunnel":
        host = (os.environ.get("SSH_CONNECTION", "").split() + [""] * 3)[2] or socket.gethostname()
        user = os.environ.get("SUDO_USER") or os.environ.get("USER") or "you"
        print(f"\nOn your own computer, open the tunnel first, and keep it open:\n\n  ssh -L {port}:localhost:{port} {user}@{host}")
    if where == "domain":
        print(f"\nPoint your reverse proxy for {address} to port {port} of this computer first.")
    link = f"{address}/#setup={token}"
    print(f"\n{'Then open' if where in ('tunnel', 'domain') else 'Open'} this link to create your passkey. It works once, for 15 minutes. Do not share it.\n\n  {link}\n")
    if where == "again":
        print(f"If you use your own domain, put it in front instead:\n\n  https://<your domain>/#setup={token}\n")
    print(f"For a new link, restart Hilait: {restart}\n")
    if where == "local" and desktop:
        webbrowser.open(link)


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


def install_service(plan, source: str, version: str) -> None:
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
    show_link(journal(since), plan.address, plan.where, plan.port, bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")),
              "run the installer again")
    print("Status: systemctl status hilait\nLog:    sudo journalctl -u hilait")


def update_service(ask: Ask, source: str, version: str) -> None:
    unit = UNIT.read_text(encoding="utf-8")
    found = re.search(r"(?m)^ExecStart=(\S+)/bin/hilait serve(.*)$", unit)
    if not found:
        raise Stop(f"{UNIT} exists, but it does not start Hilait the usual way. Nothing was changed.")
    python, old = venv_python(Path(found[1])), installed(venv_python(Path(found[1])))
    port = re.search(r"--port[ =](\d+)", found[2])
    port = int(port[1]) if port else 8765
    print(f"\nHilait {old or '(unknown version)'} is already installed as a service.")
    if newer_or_same(old, version):
        print("That is the newest version.")
        if ask.confirm(RESTART_QUESTION, False):
            since = time.time()
            run(["systemctl", "restart", "hilait"], root=True)
            wait_until_up(port, journal(since))
            show_link(journal(since), f"http://localhost:{port}", "again", port, False, "run the installer again")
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
def write_command(port: int, background: bool) -> None:
    """The "hilait" command. Without options it starts Hilait, or opens it when it runs in the background."""
    program, python = venv_python(APP_DIR / "venv").with_name("hilait.exe" if WINDOWS else "hilait"), venv_python(APP_DIR / "venv")
    COMMAND.parent.mkdir(parents=True, exist_ok=True)
    if (COMMAND.exists() or COMMAND.is_symlink()) and (COMMAND.is_symlink() or MARK not in COMMAND.read_text(encoding="utf-8", errors="replace")):
        print(f"  {COMMAND} already exists and is not from this installer, so it stays. Start Hilait with {program}")
        return
    if WINDOWS:
        start = f'"{python}" -m webbrowser "http://localhost:{port}"' if background else f'"{program}" serve --open --port {port}'
        COMMAND.write_text(f'@echo off\r\nrem {MARK}\r\nif "%~1"=="" ({start}) else ("{program}" %*)\r\n', encoding="utf-8", newline="")
        return
    q = shlex.quote
    start = f"exec {q(str(python))} -m webbrowser http://localhost:{port}" if background else f"set -- serve --open --port {port}"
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
    write_command(plan.port, plan.service)
    (APP_DIR / "install.json").write_text(json.dumps({"port": plan.port, "background": plan.service}), encoding="utf-8")
    if plan.service:
        start_background(plan.port)
        add_to_path(ask)
        show_link(background_log, plan.address, plan.where, plan.port, True, "run the installer again")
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


def update_user(ask: Ask, source: str, version: str) -> None:
    settings, python = json.loads((APP_DIR / "install.json").read_text(encoding="utf-8")), venv_python(APP_DIR / "venv")
    old = installed(python)
    print(f"\nHilait {old} is already installed.")
    if newer_or_same(old, version):
        print("That is the newest version.")
        if settings["background"] and ask.confirm(RESTART_QUESTION, False):
            start_background(settings["port"])
            show_link(background_log, f"http://localhost:{settings['port']}", "local", settings["port"], True, "run the installer again")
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
def uninstall(ask: Ask) -> None:
    service, user = UNIT.exists() if LINUX else False, (APP_DIR / "install.json").exists()
    if not service and not user:
        raise Stop("This installer has not installed Hilait here.")
    if not ask.confirm("Remove Hilait? Your data stays."):
        raise Stop("Nothing was changed.")
    if service:
        if Path("/etc/hilait/updater.json").exists():
            run([VENV / "bin" / "hilait", "updater", "uninstall"], "Removing browser updates", root=True, check=False)
        run(["systemctl", "disable", "--now", "hilait"], "Stopping the service", root=True, check=False)
        run(["rm", "-rf", UNIT, f"{UNIT}.d", VENV], "Removing the program", root=True)
        run(["systemctl", "daemon-reload"], root=True)
        print(f'\nYour data is still in {DATA}, and the account "{ACCOUNT}" still owns it.')
    if user:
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
    parser.add_argument("--service", action=argparse.BooleanOptionalAction, help="run in the background and start by itself")
    parser.add_argument("--domain", help="the domain you will open Hilait at; the default is http://localhost")
    parser.add_argument("--lan", action="store_true", help="the reverse proxy for that domain runs on another computer")
    parser.add_argument("--port", help="default: 8765")
    parser.add_argument("--updates", action=argparse.BooleanOptionalAction, help="allow updates from the browser (Linux service)")
    parser.add_argument("--start", action=argparse.BooleanOptionalAction, help="start it when the installation is done")
    parser.add_argument("--source", help="install this package instead of the newest release")
    parser.add_argument("--uninstall", action="store_true", help="remove the program and keep the data")
    return parser.parse_args(argv)


def questions(plan, ask: Ask) -> None:
    """Fill in what the options did not say."""
    remote = "SSH_CONNECTION" in os.environ or (LINUX and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")))
    possible = has_systemd() or MACOS or WINDOWS
    if plan.service and not possible:
        raise Stop("This system does not use systemd, so the installer cannot set up a service here.")
    if plan.service is None:
        always = "Always: as a service that starts with this computer" if LINUX else "Always: in the background, from when I sign in to this computer"
        plan.service = possible and ask.choose("When should Hilait run?", [("always", always), ("manual", "Only when I start it")],
                                               "always" if remote else "manual") == "always"
        if not possible:
            print("\nThis system does not use systemd, so Hilait will run only when you start it.")
    plan.where = "domain" if plan.domain else "tunnel" if remote else "local"
    if plan.service and not plan.domain:
        plan.where = ask.choose("How will you open Hilait? Your passkey will work only at that address.", [
            ("local", "On this computer"), ("tunnel", "From another computer, through an SSH tunnel"),
            ("domain", "At my own domain, with a reverse proxy and a trusted certificate")], plan.where)
    if plan.where == "domain":
        plan.domain = check_domain(plan.domain) if plan.domain else ask.text("Your domain, for example hilait.example.com", check_domain)
        if plan.service and has_systemd() and not plan.lan:
            plan.lan = not ask.confirm("Does the reverse proxy run on this computer?")
    free = next((port for port in range(8765, 8800) if port_free(port)), 8765)
    if not plan.port and free != 8765:
        print(f"\nPort 8765 is already in use on this computer.")
    print() if not ask.yes and not plan.port else None
    plan.port = check_port(plan.port) if plan.port else ask.text("Port", check_port, str(free))
    plan.address = f"https://{plan.domain}" if plan.domain else f"http://localhost:{plan.port}"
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
            update_service(ask, source, version)
            return 0
        if (APP_DIR / "install.json").exists():
            update_user(ask, source, version)
            return 0
        questions(plan, ask)
        print(f"\nHilait {version} will run {'only when you start it' if not plan.service else 'as a service' if LINUX else 'in the background'}, at {plan.address}"
              + (", and your network can reach its port" if plan.lan else ""))
        if not ask.confirm("Install it now?"):
            raise Stop("Nothing was changed.")
        if plan.service and has_systemd():
            install_service(plan, source, version)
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
