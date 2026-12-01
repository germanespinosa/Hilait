import time

import pytest

from hilait.admin_auth import AdminAuth, totp


def pytest_configure(config):
    config.addinivalue_line("markers", "real_probe: use the real SSH reachability check for access requests")


@pytest.fixture(autouse=True)
def reachable_machines(request, monkeypatch):
    """Most tests save machines with no SSH server behind them; treat them as reachable."""
    if request.node.get_closest_marker("real_probe") is None:
        async def reachable(name, host, port, timeout=None):
            return None
        monkeypatch.setattr("hilait.agents.probe_ssh", reachable)


@pytest.fixture
def activate_otp():
    def activate(runtime):
        auth = runtime.auth if hasattr(runtime, "auth") else AdminAuth(runtime)
        setup = auth.begin_setup()
        return auth.confirm_setup(totp(setup["secret"], time.time()))
    return activate
