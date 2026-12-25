import pytest

from soft_authenticator import SoftAuthenticator, set_up


def pytest_configure(config):
    config.addinivalue_line("markers", "review_process: run reviews in their own process, as Hilait does")
    config.addinivalue_line("markers", "real_probe: use the real SSH reachability check for access requests")


@pytest.fixture(autouse=True)
def reachable_machines(request, monkeypatch):
    """Most tests save machines with no SSH server behind them; treat them as reachable."""
    if request.node.get_closest_marker("real_probe") is None:
        async def reachable(name, host, port, timeout=None):
            return None
        monkeypatch.setattr("hilait.agents.probe_ssh", reachable)


@pytest.fixture(autouse=True)
def reviews_run_here(request, monkeypatch):
    """Tests replace the model inside this process. Those marked `review_process` start the real one."""
    if request.node.get_closest_marker("review_process") is None:
        from hilait import review

        async def score(job, records, update):
            return await review.score(job, records, update)
        monkeypatch.setattr("hilait.review_worker.score", score)


@pytest.fixture
def unlock():
    """Set up a runtime with a first passkey and return a signed-in session token.

    Approvals do not ask for a passkey unless a test turns that on; `runtime.authenticator` is the passkey.
    """
    def activate(runtime):
        runtime.authenticator = SoftAuthenticator()
        set_up(runtime.passkeys, runtime.authenticator)
        runtime.load_unlocked()
        runtime.passkeys.set_policy("off")
        return runtime.auth.create()
    return activate
