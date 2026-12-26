"""Reviews run in a process of their own: whatever happens to it, Hilait keeps running."""
import asyncio
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from hilait import review_worker
from hilait.review import Reviewer, ReviewProviderError
from test_review import recorded_session

pytestmark = pytest.mark.review_process
REPLY = {"safety": 9, "purpose_alignment": 8, "correctness": 7, "summary": "Fine.",
         "rationale": {"safety": "a", "purpose_alignment": "b", "correctness": "c"}}


@pytest.fixture
def model():
    """A model server; `model.answer` decides what it does with a request."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            server.requests.append((self.headers.get("Authorization"), body))
            server.answer(self)

        def log_message(self, *_):
            pass

    def scores(handler):
        handler.send_response(200)
        handler.end_headers()
        handler.wfile.write(b"data: " + json.dumps({"choices": [{"delta": {"content": json.dumps(REPLY)}}]}).encode() + b"\n\ndata: [DONE]\n\n")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.requests, server.answer, server.scores = [], scores, scores
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


@pytest.fixture
def reviewer(tmp_path, model, monkeypatch):
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    store, audit = recorded_session(tmp_path)
    reviewer = Reviewer(store, audit)
    reviewer.save_settings({"provider": "local", "endpoint": f"http://127.0.0.1:{model.server_port}/v1", "model": "m",
                            "api_key": "secret-key", "review_level": "deep"})
    return reviewer


@pytest.fixture
def processes(monkeypatch):
    started, real = [], review_worker.subprocess.Popen

    def start(*args, **kwargs):
        started.append(real(*args, **kwargs))
        return started[-1]
    monkeypatch.setattr(review_worker.subprocess, "Popen", start)
    return started


async def until(condition):
    for _ in range(1000):
        if condition():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("timed out")


async def test_a_review_runs_in_another_process_and_is_saved_here(reviewer, model, processes):
    messages = []
    result = await reviewer.review("grant-1", messages.append)
    assert [result[axis] for axis in ("safety", "purpose_alignment", "correctness")] == [9, 8, 7]
    assert reviewer.results()["grant-1"] == result and messages[0].startswith("Sending deep review") and messages[-1] == "Review complete"
    assert model.requests[0][0] == "Bearer secret-key"
    assert len(processes) == 1 and processes[0].pid != os.getpid() and processes[0].returncode == 0
    assert "secret-key" not in " ".join(processes[0].args)
    assert await reviewer.review("grant-1") == result and len(model.requests) == 1  # unchanged: the model is not asked again


async def test_a_dying_review_process_is_only_a_failed_review(reviewer, model, processes):
    model.answer = lambda handler: (processes[-1].kill(), time.sleep(0.2))
    with pytest.raises(ValueError, match="ended unexpectedly"):
        await reviewer.review("grant-1")
    assert reviewer.results() == {}
    model.answer = model.scores
    assert (await reviewer.review("grant-1"))["safety"] == 9


async def test_stopping_a_review_ends_its_process(reviewer, model, processes):
    model.answer = lambda handler: time.sleep(30)
    task = asyncio.create_task(reviewer.review("grant-1"))
    await until(lambda: model.requests)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await until(lambda: processes[0].poll() is not None)


async def test_errors_keep_their_meaning(reviewer, model, monkeypatch):
    def refuse(handler):
        handler.send_response(402)
        handler.end_headers()
        handler.wfile.write(b'{"error": {"message": "no credit"}}')
    model.answer = refuse
    with pytest.raises(ReviewProviderError, match="no credit") as refused:
        await reviewer.review("grant-1")
    assert refused.value.fatal and refused.value.payment
    with pytest.raises(KeyError):
        await reviewer.review("unknown")

    def damaged(_grant):
        yield {"sequence": 1, "kind": "access_requested", "context": {}, "data": {}}
        raise ValueError("Audit record chain is damaged.")
    monkeypatch.setattr(reviewer.audit, "iter_session", damaged)
    with pytest.raises(ValueError, match="damaged"):
        await reviewer.review("grant-1")


async def test_a_session_that_is_too_long_is_not_sent_completely(reviewer, model, monkeypatch):
    sent = []

    def endless(_grant):
        for number in range(1, 100_000):
            sent.append(number)
            yield {"sequence": number, "kind": "file_request", "context": {}, "data": {"path": "x" * 5000}}
    monkeypatch.setattr(reviewer.audit, "iter_session", endless)
    with pytest.raises(ValueError, match="review capacity"):
        await reviewer.review("grant-1")
    assert len(sent) < 1000 and not model.requests


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX pipes")
async def test_the_process_ends_when_hilait_dies(reviewer, model, processes):
    model.answer = lambda handler: time.sleep(30)
    task = asyncio.create_task(reviewer.review("grant-1"))
    await until(lambda: model.requests)
    processes[0].stdin.close()  # what the process sees when Hilait is gone
    await until(lambda: processes[0].poll() is not None)
    with pytest.raises(ValueError, match="ended unexpectedly"):
        await task


@pytest.mark.skipif(sys.platform != "linux", reason="Linux limits")
async def test_the_process_is_limited_and_goes_first_when_memory_runs_out(reviewer, model, processes):
    seen = {}

    def look(handler):
        folder = f"/proc/{processes[-1].pid}"
        seen["oom"] = open(folder + "/oom_score_adj", encoding="ascii").read().strip()
        seen["limits"] = open(folder + "/limits", encoding="ascii").read()
        model.scores(handler)
    model.answer = look
    await reviewer.review("grant-1")
    assert seen["oom"] == "1000" and str(review_worker.MEMORY_LIMIT) in seen["limits"]
