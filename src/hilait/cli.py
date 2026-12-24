"""hilait serve / hilait mcp entry points."""

from __future__ import annotations

import argparse
import getpass
import os
import webbrowser
from pathlib import Path

import uvicorn

from .server import create_app
from .tls import ensure_lan_certificate


def _open_log(parser: argparse.ArgumentParser, source: Path, target: Path | None) -> None:
    from .log_export import unseal
    target = target or (source.with_suffix("") if source.suffix == ".hilait" else source.with_suffix(".jsonl"))
    if target.exists() or target == source:
        parser.error(f"{target} already exists. Choose another name with -o.")
    partial = target.with_name(target.name + ".part")
    try:
        with source.open("rb") as stream:
            passphrase = getpass.getpass("Passphrase of the exported log: ")
            with os.fdopen(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as output:
                for piece in unseal(stream, passphrase):
                    output.write(piece)
        partial.replace(target)  # only once the whole file has been checked
    except (OSError, ValueError) as exc:
        partial.unlink(missing_ok=True)
        parser.error(str(exc))
    print(f"Wrote {target}. It is not encrypted.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="hilait", description="Hilait SSH workspace and human-controlled agent server")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="start the local web interface")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--open", action="store_true", help="open the browser at the local login screen")
    serve.add_argument("--lan", action="store_true", help="serve HTTPS on the local network using a persistent self-signed certificate")
    mcp = sub.add_parser("mcp", help="run the personal stdio MCP bridge")
    mcp.add_argument("--server", help="full HTTPS URL of the Hilait instance")
    mcp.add_argument("--ca-cert", help="trusted CA certificate for a private HTTPS instance")
    updater = sub.add_parser("updater", help="set up in-app updates (Linux systemd, run with sudo)")
    updater_sub = updater.add_subparsers(dest="updater_command", required=True)
    install = updater_sub.add_parser("install", help="install the root update helper for the Hilait service")
    install.add_argument("--unit", default="hilait.service", help="systemd unit that runs Hilait")
    install.add_argument("--user", help="service account (default: read from the unit)")
    install.add_argument("--data-dir", help="Hilait data directory (default: read from the unit)")
    install.add_argument("--health-url", help="local health URL (default: built from the unit's --port/--lan)")
    remove = updater_sub.add_parser("uninstall", help="remove the update helper")
    remove.add_argument("--unit", default="hilait.service")
    remove.add_argument("--data-dir")
    open_log = sub.add_parser("open-log", help="decrypt an activity log exported with a passphrase")
    open_log.add_argument("file", type=Path)
    open_log.add_argument("-o", "--output", type=Path, help="default: the same name without .hilait")
    args = parser.parse_args()
    if args.command == "open-log":
        _open_log(parser, args.file, args.output)
        return
    if args.command == "updater":
        import sys
        from .updates import detect, install_updater, uninstall_updater
        if not sys.platform.startswith("linux") or not hasattr(os, "geteuid") or os.geteuid() != 0:
            parser.error("Run this on the Linux server with sudo, e.g. `sudo hilait updater install`.")
        found = detect(args.unit)
        data_dir = args.data_dir or found["data_dir"]
        if args.updater_command == "uninstall":
            uninstall_updater(data_dir)
            print("Hilait updater removed.")
            return
        written, restart = install_updater(unit=args.unit, python=sys.executable, user=args.user or found["user"],
                                           data_dir=data_dir, health_url=args.health_url or found["health_url"],
                                           transfer_dir=found.get("transfer_dir"))
        print("Hilait updater installed:\n  " + "\n  ".join(written))
        if restart:
            print(f"The service may now write its transfer folder. Restart it to apply: sudo systemctl restart {args.unit}")
        print(f"Service {args.unit}, data {data_dir}, health {args.health_url or found['health_url']}.")
        print("Open Settings → Updates in Hilait to install new versions.")
        return
    if args.command == "mcp":
        from .mcp_server import build_mcp
        build_mcp(args.server, args.ca_cert).run(transport="stdio")
        return
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("For network access, use --lan to enable HTTPS. --host is for loopback only.")
    if not 1 <= args.port <= 65535:
        parser.error("Port must be between 1 and 65535.")
    app = create_app()
    runtime = app.state.runtime
    uvicorn_options = {}
    if args.lan:
        certificate, private_key, fingerprint, addresses = ensure_lan_certificate(runtime.store.files)
        uvicorn_options = {"ssl_certfile": str(certificate), "ssl_keyfile": str(private_key)}
        for address in addresses:
            print(f"Hilait LAN: https://{address}:{args.port}", flush=True)
        if not addresses:
            print(f"Hilait LAN: https://<this-server's-IP>:{args.port}", flush=True)
        print(f"Self-signed certificate SHA-256: {fingerprint}", flush=True)
        print("Passkeys need a domain name with a trusted certificate: reach this listener through a reverse proxy.",
              flush=True)
    # Passkeys work on "localhost" but not on 127.0.0.1.
    url = f"{'https' if args.lan else 'http'}://localhost:{args.port}"
    if not args.lan:
        print(f"Hilait: {url}", flush=True)
    path = "/"
    if not runtime.passkeys.configured:
        path = "/#setup=" + runtime.passkeys.invite()["token"]
        print("\nHilait is not set up yet. Open this link within 15 minutes to create your passkey. Use the address you "
              "will always open Hilait at, because the passkey works only there:", flush=True)
        if not args.lan:
            print(f"  {url}{path}", flush=True)
        print(f"  https://<your Hilait domain>{path}", flush=True)
        print("The link works once. Restart Hilait to get a new one.\n", flush=True)
    else:
        print("Hilait is locked. Sign in with your passkey to unlock it.", flush=True)
    if args.open:
        webbrowser.open(url + path)
    import logging
    logging.getLogger("httpx").setLevel(logging.WARNING)  # it logs every request at INFO
    uvicorn.run(app, host="0.0.0.0" if args.lan else args.host, port=args.port,
                log_level="info", timeout_graceful_shutdown=30, **uvicorn_options)
