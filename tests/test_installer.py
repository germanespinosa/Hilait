"""The installer's questions and file contents. CI also runs the real installers on each system."""

import importlib.util
import json
import os
import socket
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("hilait_install", ROOT / "deploy" / "install.py")
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)


@pytest.fixture
def answers(monkeypatch):
    """Answer the questions in order, and fail if there are too many or too few."""
    monkeypatch.setattr(install, "port_free", lambda port: port != 8765)
    for name in ("SSH_CONNECTION", "DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)

    def give(argv, *replies):
        left = list(replies)
        monkeypatch.setattr("builtins.input", lambda prompt="": left.pop(0))
        plan = install.parse(argv)
        install.questions(plan, install.Ask(plan.yes))
        assert not left
        return plan
    return give


def test_linux_service_questions(answers, monkeypatch):
    monkeypatch.setattr(install, "has_systemd", lambda: True)
    monkeypatch.setattr(install, "LINUX", True)
    plan = answers([], "1", "3", "192.168.1.5", "https://Hilait.Example.com/", "n", "8765", "80", "", "y")
    assert (plan.service, plan.address, plan.lan, plan.port, plan.updates) == (True, "https://hilait.example.com", True, 8766, True)
    plan = answers([], "", "", "9000", "n")  # a server without a screen: a service, reached through a tunnel
    assert (plan.service, plan.where, plan.address, plan.lan, plan.updates) == (True, "tunnel", "http://localhost:9000", False, False)


def test_manual_start_asks_only_for_the_port(answers):
    plan = answers(["--no-service"], "")
    assert (plan.service, plan.port, plan.address, plan.lan) == (False, 8766, "http://localhost:8766", False)


def test_options_replace_the_questions(answers, monkeypatch):
    monkeypatch.setattr(install, "has_systemd", lambda: True)
    plan = answers(["--yes", "--service", "--domain", "hilait.example.com", "--port", "9001"])
    assert (plan.address, plan.port, plan.lan, plan.updates) == ("https://hilait.example.com", 9001, False, True)
    with pytest.raises(ValueError):
        answers(["--yes", "--no-service", "--port", "8765"])  # in use


def test_no_service_without_systemd(answers, monkeypatch):
    for name, value in (("has_systemd", lambda: False), ("LINUX", True), ("MACOS", False), ("WINDOWS", False)):
        monkeypatch.setattr(install, name, value)
    assert answers([], "").service is False
    with pytest.raises(install.Stop):
        answers(["--service"])


def test_no_terminal_explains_the_options(monkeypatch):
    def closed(prompt=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", closed)
    with pytest.raises(install.Stop, match="--yes"):
        install.Ask(False).confirm("Install?")


@pytest.mark.parametrize("name", ["localhost", "10.0.0.1", "hilait", "http://hilait.example.com", "a b.com", "hilait.example.com/x", ""])
def test_refuses_addresses_where_passkeys_do_not_work(name):
    with pytest.raises(ValueError):
        install.check_domain(name)


def test_a_port_in_use_is_noticed():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        assert install.port_free(busy.getsockname()[1]) is False


def test_unit_is_closed_to_the_network_unless_asked():
    template = (ROOT / "deploy" / "hilait.service").read_text(encoding="utf-8")
    assert "--lan --port" not in template
    unit = install.unit_text(template, 9000, False)
    assert "ExecStart=/opt/hilait-venv/bin/hilait serve --port 9000\n" in unit and "NoNewPrivileges=yes" in unit
    assert "ExecStart=/opt/hilait-venv/bin/hilait serve --lan --port 9000\n" in install.unit_text(template, 9000, True)


def test_newest_release_is_installed_by_commit(monkeypatch):
    monkeypatch.setattr(install, "fetch", lambda path: json.dumps({"releases": [
        {"version": "2.0.0", "commit": ""}, {"version": "1.9.0", "commit": "a" * 40}, {"version": "1.8.0", "commit": "b" * 40}]}))
    assert install.latest() == ("1.9.0", f"https://github.com/hilait-dev/hilait/archive/{'a' * 40}.zip")
    assert install.newer_or_same("1.10.0", "1.9.0") and not install.newer_or_same("1.9.0", "1.10.0")
    assert not install.newer_or_same("", "1.9.0")


@pytest.mark.skipif(os.name == "nt", reason="a shell script")
def test_the_hilait_command(tmp_path, monkeypatch):
    app, command = tmp_path / "the app", tmp_path / "bin" / "hilait"
    monkeypatch.setattr(install, "APP_DIR", app)
    monkeypatch.setattr(install, "COMMAND", command)
    program = app / "venv" / "bin" / "hilait"
    program.parent.mkdir(parents=True)
    program.write_text('#!/bin/sh\necho "$@"\n')
    program.chmod(0o755)
    install.write_command(9000, False)
    output = lambda *options: subprocess.run([command, *options], capture_output=True, text=True).stdout.strip()
    assert output() == "serve --open --port 9000"
    assert output("mcp", "--server", "https://x") == "mcp --server https://x"
    command.write_text("something else")  # another program with this name is left alone
    install.write_command(9001, False)
    assert command.read_text() == "something else"


@pytest.mark.skipif(os.name == "nt", reason="needs sh")
def test_shell_script_finds_no_old_python(tmp_path):
    old = tmp_path / "python3"
    old.write_text('#!/bin/sh\necho 3.9\nexit 1\n')
    old.chmod(0o755)
    result = subprocess.run(["sh", str(ROOT / "install.sh")], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                            start_new_session=True, env={**os.environ, "HILAIT_PYTHON": str(old)})
    assert result.returncode == 1 and "This computer has 3.9" in result.stdout


def test_downloads_are_tried_again(monkeypatch):
    calls = []

    def busy(url, timeout):
        calls.append(url)
        raise OSError("HTTP Error 503")
    monkeypatch.setenv("HILAIT_BASE", "https://example.com")
    monkeypatch.setattr(install.urllib.request, "urlopen", busy)
    monkeypatch.setattr(install.shutil, "which", lambda name: None)
    monkeypatch.setattr(install.time, "sleep", lambda seconds: None)
    with pytest.raises(install.Stop, match="503"):
        install.fetch("releases.json")
    assert len(calls) == 4
