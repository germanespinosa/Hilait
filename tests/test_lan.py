"""LAN mode must configure HTTPS and retain one stable local identity."""

import hashlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from hilait import cli
from hilait.server import create_app
from hilait import tls
from soft_authenticator import SoftAuthenticator, set_up


def test_lan_certificate_is_reused_and_matches_printed_fingerprint(tmp_path, monkeypatch):
    monkeypatch.setattr(tls, "lan_addresses", lambda: ["10.0.10.5"])
    certificate, key, fingerprint, addresses = tls.ensure_lan_certificate(tmp_path)
    parsed = x509.load_pem_x509_certificate(certificate.read_bytes())
    assert fingerprint == hashlib.sha256(parsed.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert addresses == ["10.0.10.5"]
    assert "10.0.10.5" in str(parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    original_key = key.read_bytes()
    assert tls.ensure_lan_certificate(tmp_path)[:3] == (certificate, key, fingerprint)
    assert key.read_bytes() == original_key


def run_cli(app, monkeypatch, *arguments):
    observed, opened = {}, []
    monkeypatch.setattr(cli, "create_app", lambda: app)
    monkeypatch.setattr(tls, "lan_addresses", lambda: ["10.0.10.5"])
    monkeypatch.setattr(cli.uvicorn, "run", lambda *args, **kwargs: observed.update(kwargs))
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)
    monkeypatch.setattr(sys, "argv", ["hilait", "serve", *arguments])
    cli.main()
    return observed, opened


def test_first_start_prints_a_working_setup_link(tmp_path, monkeypatch, capsys):
    app = create_app(tmp_path)
    _, opened = run_cli(app, monkeypatch, "--open")
    output = capsys.readouterr().out
    token = opened[0].partition("http://localhost:8765/#setup=")[2]
    assert token and f"https://<your Hilait domain>/#setup={token}" in output
    set_up(app.state.runtime.passkeys, SoftAuthenticator(), token=token)
    assert app.state.runtime.passkeys.configured


def test_later_starts_print_no_link(tmp_path, monkeypatch, capsys, unlock):
    unlock(create_app(tmp_path).state.runtime)
    observed, opened = run_cli(create_app(tmp_path), monkeypatch, "--lan", "--open")
    output = capsys.readouterr().out
    assert "https://10.0.10.5:8765" in output and "Hilait is locked" in output and "#setup" not in output
    assert opened == ["https://localhost:8765/"]
    assert observed["host"] == "0.0.0.0" and observed["ssl_certfile"] and observed["ssl_keyfile"]
