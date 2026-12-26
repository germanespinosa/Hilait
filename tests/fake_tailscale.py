"""Stands in for the Tailscale command in CI, where no account is signed in: `tailscale serve` only records what it was told."""

import json
import re
import sys
import tempfile
from pathlib import Path

STATE = Path(tempfile.gettempdir()) / "fake-tailscale.json"
shares = json.loads(STATE.read_text()) if STATE.exists() else {}
arguments = sys.argv[1:]
if arguments == ["status", "--json"]:
    print(json.dumps({"BackendState": "Running", "Self": {"DNSName": "pc.tail1234.ts.net."}}))
elif arguments == ["serve", "status", "--json"]:
    print(json.dumps({"TCP": {port: {"HTTPS": True} for port in shares},
                      "Web": {f"pc.tail1234.ts.net:{port}": {"Handlers": {"/": {"Proxy": to}}} for port, to in shares.items()}}))
elif arguments[0] == "serve":
    port = re.search(r"--https=(\d+)", " ".join(arguments))[1]
    if arguments[-1] == "off":
        del shares[port]
    else:
        shares[port] = arguments[-1]
    STATE.write_text(json.dumps(shares))
    STATE.chmod(0o666)
else:
    raise SystemExit(f"unexpected: {arguments}")
